#!/usr/bin/env python3
"""Run the SSH comparison CLI with an optional isolated terminal."""

import errno
import os
import pty
import select
import signal
import sys
import tempfile
import termios
import time


def main():
    args = sys.argv[1:]
    if os.environ.get("API_OUTPUT"):
        args[-1:] = ["api", "call", "session.list"]
    if not os.environ.get("PTY_MODE"):
        os.execv(args[0], args)

    # Askpass requires terminal stdin and stderr, not stdout. Keep the
    # successful API result redirected so terminal JSON styling is not
    # part of the transport comparison.
    output = tempfile.TemporaryFile() if os.environ.get("API_OUTPUT") else None
    pid, master = pty.fork()
    if pid == 0:
        if output is not None:
            os.dup2(output.fileno(), 1)
        os.execv(args[0], args)

    transcript = bytearray()
    prompt = os.environ.get("ASK", os.environ.get("ASK_1", "")).encode()
    answer = os.environ.get("ANSWER", "example").encode() + b"\n"
    if os.environ.get("ANSWER_SIGNAL") == "interrupt":
        answer = b"\x03"
    elif os.environ.get("ANSWER_SIGNAL") == "eof":
        answer = b"\x04"
    sent = 0
    deadline = time.monotonic() + 15
    status = None
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b""
                if not chunk:
                    break
                transcript.extend(chunk)
                if prompt and transcript.count(prompt) > sent and os.environ.get("ASK_HINT") != "none":
                    time.sleep(float(os.environ.get("ANSWER_DELAY", "0")))
                    # A program turns echo off around a secret question,
                    # and may do so just after it shows the question.
                    # Answer once it has, as a person would, so that
                    # whether the answer echoes does not depend on timing.
                    # A question asked with echo on gets its answer after
                    # a second.
                    echo_deadline = time.monotonic() + 1
                    while termios.tcgetattr(master)[3] & termios.ECHO and time.monotonic() < echo_deadline:
                        time.sleep(0.01)
                    os.write(master, answer)
                    if os.environ.get("ANSWER_SIGNAL") == "eof":
                        time.sleep(0.1)
                        os.write(master, b"example\n")
                    sent += 1
            ended, status_now = os.waitpid(pid, os.WNOHANG)
            if ended:
                status = status_now
                # Drain the terminal before closing it. Process exit can
                # arrive before the final output is read from the PTY.
                while select.select([master], [], [], 0)[0]:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    transcript.extend(chunk)
                break
        else:
            raise TimeoutError("SSH comparison command did not finish")
        if status is None:
            _, status = os.waitpid(pid, 0)
        sys.stdout.buffer.write(transcript)
        if output is not None:
            output.seek(0)
            sys.stdout.buffer.write(output.read())
        code = os.waitstatus_to_exitcode(status)
        return code if code >= 0 else 128 - code
    finally:
        os.close(master)
        if output is not None:
            output.close()
        if status is None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


if __name__ == "__main__":
    sys.exit(main())
