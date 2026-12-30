#!/usr/bin/env python3
# The full-screen view in a real terminal, against a real SSH server on 127.0.0.1.
# This terminal never answers questions about its colours, like some real ones.
import pty,os,sys,time,select,fcntl,termios,struct,subprocess,tempfile,getpass,shutil,socket
os.chdir(os.path.dirname(os.path.abspath(__file__))+'/..')
d=os.path.realpath(tempfile.mkdtemp()); exe=d+'/sshlink'; subprocess.run(['go','build','-o',exe,'.'],check=True)
fails=0; os.environ.pop('SSH_AUTH_SOCK',None); h=d+'/h'; os.makedirs(h+'/.ssh',0o700); os.chmod(h,0o700)
for k in('key','hk'): subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',d+'/'+k],check=True)
open(d+'/c','w').write(f'Port 42611\nListenAddress 127.0.0.1\nHostKey {d}/hk\nAuthorizedKeysFile {d}/key.pub\nStrictModes no\nUsePAM no\nPidFile none\nSetEnv WHICH=there\n')
srv=subprocess.Popen(['/usr/sbin/sshd','-D','-f',d+'/c','-E',d+'/log'])
pid,fd=pty.fork()
if pid==0:
    os.environ.update(SSHLINK_HOME=h,TERM='xterm-256color'); os.environ.pop('NO_COLOR',None); os.execv(exe,[exe])
fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',36,120,0,0))
buf=b''
def read(t,want=None):
    global buf; end=time.time()+t; start=len(buf)
    while time.time()<end:
        if select.select([fd],[],[],0.1)[0]:
            try: buf+=os.read(fd,65536)
            except OSError: return False
        if want and want.encode() in buf[start:]: return True
    return not want
def key(k): os.write(fd,k.encode())
def step(n,ok):
    global fails; fails+=not ok; print('PASS' if ok else 'FAIL',n,flush=True)
step('opens at once, also if the terminal does not answer',read(3,'Nothing here yet'))
key('a'); step('asks for a command',read(3,'Paste the command'))
key(f'ssh -i {d}/key -p 42611 {getpass.getuser()}@127.0.0.1'); read(.5); key('\r')
step('shows the key first',read(6,'SHA256:'))
key('y'); step('asks for a name',read(3,'call it')); key('\x15'); read(.3); key('box'); read(.3); key('\r')
step('added',read(3,'Added box'))
key('\r'); step('Enter leaves the screen',read(6,'\x1b[?1049l')); read(2); key('echo IN-$WHICH\r'); step('and it is the server',read(4,'IN-there')); key('exit\r')
step('comes back afterwards',read(5,'Login'))
key('f'); read(.3); key('42630:22'); read(.3); key('\r'); step('opens a port',read(6,'open'))
key('q'); step('asks before closing ports',read(3,'Quit?')); key('y'); t=time.time()
try:
    while time.time()-t<5 and os.waitpid(pid,os.WNOHANG)[0]==0: read(.1)
    done=time.time()-t<5
except ChildProcessError: done=True
step('ends',done); step('gives the terminal back',b'\x1b[?1049l' in buf)
s=socket.socket(); step('port closed',s.connect_ex(('127.0.0.1',42630))!=0)
srv.terminate(); shutil.rmtree(d,ignore_errors=True)
print('all passed' if not fails else f'{fails} failed'); sys.exit(fails)
