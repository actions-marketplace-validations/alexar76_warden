# Run `warden-mcp pins approve` in a pseudo-terminal, type the confirmation when asked. Args: node bin state [extra...]
import os, pty, sys, time, select
node, bin_, state, *extra = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(node, [node, bin_, 'pins', 'approve', '--id', 'fixture', '--state-dir', state, *extra])
buf, sent, deadline = b'', False, time.time() + 30
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.5)
    if r:
        try: chunk = os.read(fd, 4096)
        except OSError: break
        if not chunk: break
        buf += chunk
        if not sent and b'to confirm:' in buf:
            time.sleep(0.2); os.write(fd, b'approve fixture\r'); sent = True
_, status = os.waitpid(pid, 0)
text = buf.decode('utf8', 'replace').replace('\r', '')
lines = [l for l in text.split('\n') if l.strip()]
print('exit', os.waitstatus_to_exitcode(status) if hasattr(os, 'waitstatus_to_exitcode') else status >> 8, '|', ' / '.join(lines[-2:])[-220:])
