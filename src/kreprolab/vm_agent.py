"""Guest-side control agent source for long-lived KReproLab VMs.

`/init` starts this agent on the second emulated serial port. The host talks to
it through QEMU's chardev socket; the wire protocol is line oriented and all
binary/text payloads are base64 encoded so serial framing stays intact.

Requests (one line each)::

    REQ <id> PING
    REQ <id> EXEC <timeout-seconds> <b64-cwd> <b64-argv0> [<b64-argvN> ...]
    REQ <id> READ <b64-path>
    REQ <id> SYNC
    REQ <id> POWEROFF

Responses::

    OK <id> [<b64-info>]
    OUT <id> <b64-chunk>
    ERR <id> <b64-chunk>
    DATA <id> <b64-chunk>
    END <id> <byte-count>
    DONE <id> <exit-code>
    FAIL <id> <b64-message>

The agent is intentionally small and dependency-free: it is linked statically
and runs as the only control surface besides the interactive console.
"""

CONTROL_AGENT_C_SOURCE = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/io.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define LINE_BUFFER_BYTES (256 * 1024)
#define IO_CHUNK_BYTES 4096
#define MAX_ARGV 64

static int agent_fd = -1;
static volatile sig_atomic_t child_group = 0;
static volatile sig_atomic_t child_timed_out = 0;

static const char B64_TABLE[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int write_all(int fd, const void *buffer, size_t length) {
    const char *cursor = buffer;
    while (length > 0) {
        ssize_t written = write(fd, cursor, length);
        if (written < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        cursor += written;
        length -= (size_t)written;
    }
    return 0;
}

static int sendf(int fd, const char *format, ...) {
    va_list args;
    va_list copy;
    va_start(args, format);
    va_copy(copy, args);
    int size = vsnprintf(NULL, 0, format, copy);
    va_end(copy);
    if (size < 0) {
        va_end(args);
        return -1;
    }
    char *line = malloc((size_t)size + 2);
    if (line == NULL) {
        va_end(args);
        return -1;
    }
    vsnprintf(line, (size_t)size + 1, format, args);
    va_end(args);
    line[size] = '\n';
    int rc = write_all(fd, line, (size_t)size + 1);
    free(line);
    return rc;
}

static char *b64_encode(const unsigned char *data, size_t length) {
    size_t out_length = 4 * ((length + 2) / 3);
    char *out = malloc(out_length + 1);
    if (out == NULL) return NULL;
    size_t in = 0;
    size_t pos = 0;
    while (in + 3 <= length) {
        unsigned value = ((unsigned)data[in] << 16) | ((unsigned)data[in + 1] << 8) | data[in + 2];
        out[pos++] = B64_TABLE[(value >> 18) & 0x3f];
        out[pos++] = B64_TABLE[(value >> 12) & 0x3f];
        out[pos++] = B64_TABLE[(value >> 6) & 0x3f];
        out[pos++] = B64_TABLE[value & 0x3f];
        in += 3;
    }
    if (length - in == 1) {
        unsigned value = (unsigned)data[in] << 16;
        out[pos++] = B64_TABLE[(value >> 18) & 0x3f];
        out[pos++] = B64_TABLE[(value >> 12) & 0x3f];
        out[pos++] = '=';
        out[pos++] = '=';
    } else if (length - in == 2) {
        unsigned value = ((unsigned)data[in] << 16) | ((unsigned)data[in + 1] << 8);
        out[pos++] = B64_TABLE[(value >> 18) & 0x3f];
        out[pos++] = B64_TABLE[(value >> 12) & 0x3f];
        out[pos++] = B64_TABLE[(value >> 6) & 0x3f];
        out[pos++] = '=';
    }
    out[pos] = '\0';
    return out;
}

static int b64_value(unsigned char value) {
    if (value >= 'A' && value <= 'Z') return value - 'A';
    if (value >= 'a' && value <= 'z') return value - 'a' + 26;
    if (value >= '0' && value <= '9') return value - '0' + 52;
    if (value == '+') return 62;
    if (value == '/') return 63;
    return -1;
}

static unsigned char *b64_decode(const char *text, size_t *out_length) {
    size_t length = strlen(text);
    unsigned char *out = malloc((length / 4 + 1) * 3 + 1);
    if (out == NULL) return NULL;
    size_t pos = 0;
    unsigned accumulator = 0;
    int bits = 0;
    for (size_t i = 0; i < length; i++) {
        unsigned char value = (unsigned char)text[i];
        if (value == '=') break;
        if (value == ' ' || value == '\t' || value == '\r' || value == '\n') continue;
        int decoded = b64_value(value);
        if (decoded < 0) {
            free(out);
            return NULL;
        }
        accumulator = (accumulator << 6) | (unsigned)decoded;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[pos++] = (unsigned char)((accumulator >> bits) & 0xff);
        }
    }
    *out_length = pos;
    return out;
}

static char *b64_decode_string(const char *text) {
    size_t length = 0;
    unsigned char *decoded = b64_decode(text, &length);
    if (decoded == NULL) return NULL;
    char *string = realloc(decoded, length + 1);
    if (string == NULL) {
        free(decoded);
        return NULL;
    }
    string[length] = '\0';
    return string;
}

static void send_fail(const char *id, const char *message) {
    char *encoded = b64_encode((const unsigned char *)message, strlen(message));
    if (encoded == NULL) {
        sendf(agent_fd, "FAIL %s %s", id, "");
    } else {
        sendf(agent_fd, "FAIL %s %s", id, encoded);
        free(encoded);
    }
}

static void send_chunk(const char *kind, const char *id, const unsigned char *data, size_t length) {
    char *encoded = b64_encode(data, length);
    if (encoded == NULL) return;
    sendf(agent_fd, "%s %s %s", kind, id, encoded);
    free(encoded);
}

struct line_reader {
    int fd;
    unsigned char buffer[8192];
    size_t position;
    size_t length;
    int overflow;
};

static ssize_t read_line(struct line_reader *reader, char *out, size_t capacity) {
    size_t used = 0;
    reader->overflow = 0;
    for (;;) {
        while (reader->position < reader->length) {
            unsigned char value = reader->buffer[reader->position++];
            if (value == '\n') {
                if (used > 0 && out[used - 1] == '\r') used--;
                out[used] = '\0';
                return reader->overflow ? -2 : (ssize_t)used;
            }
            if (used + 1 < capacity) {
                out[used++] = (char)value;
            } else {
                reader->overflow = 1;
            }
        }
        ssize_t got = read(reader->fd, reader->buffer, sizeof(reader->buffer));
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (got == 0) {
            out[used] = '\0';
            return reader->overflow ? -2 : (ssize_t)used;
        }
        reader->position = 0;
        reader->length = (size_t)got;
    }
}

static int split_tokens(char *line, char **tokens, int maximum) {
    int count = 0;
    char *cursor = line;
    while (*cursor != '\0') {
        while (*cursor == ' ' || *cursor == '\t') cursor++;
        if (*cursor == '\0') break;
        if (count >= maximum) return -1;
        tokens[count++] = cursor;
        while (*cursor != '\0' && *cursor != ' ' && *cursor != '\t') cursor++;
        if (*cursor != '\0') *cursor++ = '\0';
    }
    return count;
}

static void on_alarm(int signal_number) {
    (void)signal_number;
    child_timed_out = 1;
    if (child_group > 0) kill(-child_group, SIGKILL);
}

static void cmd_ping(const char *id) {
    struct utsname info;
    char text[512];
    if (uname(&info) == 0) {
        snprintf(text, sizeof(text), "%s %s %s", info.sysname, info.release, info.machine);
    } else {
        snprintf(text, sizeof(text), "uname-failed");
    }
    char *encoded = b64_encode((const unsigned char *)text, strlen(text));
    if (encoded == NULL) {
        send_fail(id, "out of memory");
        return;
    }
    sendf(agent_fd, "OK %s %s", id, encoded);
    free(encoded);
}

static void cmd_exec(const char *id, char **arguments, int count) {
    if (count < 3) {
        send_fail(id, "EXEC requires timeout, cwd and argv");
        return;
    }
    errno = 0;
    char *end = NULL;
    long timeout = strtol(arguments[0], &end, 10);
    if (errno != 0 || end == arguments[0] || timeout < 0) timeout = 0;
    if (timeout > 86400) timeout = 86400;

    char *cwd = b64_decode_string(arguments[1]);
    if (cwd == NULL) {
        send_fail(id, "invalid cwd encoding");
        return;
    }
    char *argv[MAX_ARGV + 1];
    int argc = 0;
    for (int i = 2; i < count; i++) {
        if (argc >= MAX_ARGV) {
            send_fail(id, "too many arguments");
            goto cleanup_argv;
        }
        argv[argc] = b64_decode_string(arguments[i]);
        if (argv[argc] == NULL) {
            send_fail(id, "invalid argument encoding");
            goto cleanup_argv;
        }
        argc++;
    }
    argv[argc] = NULL;

    {
        int stdout_pipe[2] = {-1, -1};
        int stderr_pipe[2] = {-1, -1};
        int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (cache_pipe_failure(stdout_pipe, stderr_pipe, null_fd)) {
            send_fail(id, strerror(errno));
            goto cleanup_argv;
        }
        pid_t child = fork();
        if (child == 0) {
            close(stdout_pipe[0]);
            close(stderr_pipe[0]);
            setpgid(0, 0);
            if (null_fd >= 0) dup2(null_fd, STDIN_FILENO);
            dup2(stdout_pipe[1], STDOUT_FILENO);
            dup2(stderr_pipe[1], STDERR_FILENO);
            close(stdout_pipe[1]);
            close(stderr_pipe[1]);
            if (null_fd > STDERR_FILENO) close(null_fd);
            if (cwd[0] != '\0' && chdir(cwd) != 0) {
                dprintf(STDERR_FILENO, "chdir %s: %s\n", cwd, strerror(errno));
                _exit(126);
            }
            execvp(argv[0], argv);
            dprintf(STDERR_FILENO, "exec %s: %s\n", argv[0], strerror(errno));
            _exit(127);
        }
        close(stdout_pipe[1]);
        close(stderr_pipe[1]);
        if (null_fd >= 0) close(null_fd);
        if (child < 0) {
            send_fail(id, strerror(errno));
            close(stdout_pipe[0]);
            close(stderr_pipe[0]);
            goto cleanup_argv;
        }
        setpgid(child, child);
        child_group = child;
        child_timed_out = 0;
        if (timeout > 0) alarm((unsigned)timeout);
        sendf(agent_fd, "OK %s", id);

        fcntl(stdout_pipe[0], F_SETFL, fcntl(stdout_pipe[0], F_GETFL) | O_NONBLOCK);
        fcntl(stderr_pipe[0], F_SETFL, fcntl(stderr_pipe[0], F_GETFL) | O_NONBLOCK);
        struct pollfd descriptors[2] = {
            {stdout_pipe[0], POLLIN, 0},
            {stderr_pipe[0], POLLIN, 0},
        };
        int open_descriptors = 2;
        unsigned char buffer[IO_CHUNK_BYTES];
        while (open_descriptors > 0) {
            int ready = poll(descriptors, 2, -1);
            if (ready < 0) {
                if (errno == EINTR) continue;
                break;
            }
            for (int i = 0; i < 2; i++) {
                if (descriptors[i].fd < 0 || descriptors[i].revents == 0) continue;
                ssize_t got = read(descriptors[i].fd, buffer, sizeof(buffer));
                if (got > 0) {
                    send_chunk(i == 0 ? "OUT" : "ERR", id, buffer, (size_t)got);
                } else if (got == 0 || (errno != EAGAIN && errno != EINTR)) {
                    close(descriptors[i].fd);
                    descriptors[i].fd = -1;
                    open_descriptors--;
                }
            }
        }
        alarm(0);
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        child_group = 0;
        int code = child_timed_out
            ? 124
            : (WIFEXITED(status) ? WEXITSTATUS(status)
                                 : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1));
        sendf(agent_fd, "DONE %s %d", id, code);
        close(stdout_pipe[0]);
        close(stderr_pipe[0]);
    }

cleanup_argv:
    for (int i = 0; i < argc; i++) free(argv[i]);
    free(cwd);
}

static void cmd_read(const char *id, const char *encoded_path) {
    char *path = b64_decode_string(encoded_path);
    if (path == NULL) {
        send_fail(id, "invalid path encoding");
        return;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        send_fail(id, strerror(errno));
        free(path);
        return;
    }
    sendf(agent_fd, "OK %s", id);
    unsigned char buffer[IO_CHUNK_BYTES];
    unsigned long total = 0;
    ssize_t got;
    while ((got = read(fd, buffer, sizeof(buffer))) > 0) {
        send_chunk("DATA", id, buffer, (size_t)got);
        total += (unsigned long)got;
    }
    if (got < 0) {
        send_fail(id, strerror(errno));
    } else {
        sendf(agent_fd, "END %s %lu", id, total);
    }
    close(fd);
    free(path);
}

static void cmd_poweroff(const char *id) {
    sendf(agent_fd, "OK %s", id);
    sync();
    reboot(RB_POWER_OFF);
    if (ioperm(0xf4, 4, 1) == 0) {
        outl(0x10, 0xf4);
    }
    _exit(0);
}

static void handle_line(char *line) {
    char *tokens[128];
    int count = split_tokens(line, tokens, 128);
    if (count < 3 || strcmp(tokens[0], "REQ") != 0) {
        send_fail(count >= 2 ? tokens[1] : "-", "malformed request");
        return;
    }
    const char *id = tokens[1];
    const char *operation = tokens[2];
    if (strcmp(operation, "PING") == 0 || strcmp(operation, "INFO") == 0) {
        cmd_ping(id);
    } else if (strcmp(operation, "EXEC") == 0) {
        cmd_exec(id, &tokens[3], count - 3);
    } else if (strcmp(operation, "READ") == 0) {
        if (count < 4) {
            send_fail(id, "READ requires a path");
        } else {
            cmd_read(id, tokens[3]);
        }
    } else if (strcmp(operation, "SYNC") == 0) {
        sync();
        sendf(agent_fd, "OK %s", id);
    } else if (strcmp(operation, "POWEROFF") == 0) {
        cmd_poweroff(id);
    } else {
        send_fail(id, "unsupported operation");
    }
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/dev/ttyS1";
    agent_fd = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (agent_fd < 0) {
        dprintf(STDERR_FILENO, "kreprolab-agent: open %s: %s\n", path, strerror(errno));
        return 1;
    }
    struct termios settings;
    if (tcgetattr(agent_fd, &settings) == 0) {
        cfmakeraw(&settings);
        settings.c_cflag |= CLOCAL | CREAD;
        tcsetattr(agent_fd, TCSANOW, &settings);
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGALRM, on_alarm);

    char *line = malloc(LINE_BUFFER_BYTES);
    if (line == NULL) return 1;
    struct line_reader reader = {.fd = agent_fd};
    for (;;) {
        ssize_t length = read_line(&reader, line, LINE_BUFFER_BYTES);
        if (length == -1) break;
        if (length == -2) {
            send_fail("-", "request line too long");
            continue;
        }
        if (length == 0) continue;
        handle_line(line);
    }
    free(line);
    close(agent_fd);
    return 0;
}
"""


# The C helper above grew a compact pipe setup; keep it separate so the failure
# path is readable and every descriptor is initialized before use.
_PIPE_HELPER = r"""
static int cache_pipe_failure(int stdout_pipe[2], int stderr_pipe[2], int null_fd) {
    if (null_fd < 0 || pipe2(stdout_pipe, O_CLOEXEC) != 0 || pipe2(stderr_pipe, O_CLOEXEC) != 0) {
        if (stdout_pipe[0] >= 0) close(stdout_pipe[0]);
        if (stdout_pipe[1] >= 0) close(stdout_pipe[1]);
        if (stderr_pipe[0] >= 0) close(stderr_pipe[0]);
        if (stderr_pipe[1] >= 0) close(stderr_pipe[1]);
        if (null_fd >= 0) close(null_fd);
        return 1;
    }
    return 0;
}
"""


def control_agent_source() -> str:
    """Return the complete C translation unit for the guest control agent."""
    marker = "static void on_alarm(int signal_number) {"
    if marker not in CONTROL_AGENT_C_SOURCE:
        raise AssertionError("control agent source lost its anchor")
    return CONTROL_AGENT_C_SOURCE.replace(marker, _PIPE_HELPER + "\n" + marker, 1)
