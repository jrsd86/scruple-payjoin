"""Exercise separate CLI launches over loopback, including aborted sessions."""
import subprocess as sp
import sys,json
exe=sys.argv[1]
def launch(amount):
    p=sp.Popen([exe,'receive',str(amount)],stderr=sp.PIPE,text=True)
    for line in p.stderr:
        if line.startswith('bash run-demo.sh send '):
            return p,line.split()[-1]
    raise RuntimeError('missing invitation')
def send(n,token):
    return sp.run([exe,'send',str(n),token],capture_output=True,text=True,timeout=180)
p,first=launch(5000)
assert send(6000,first).returncode!=0
assert p.wait(timeout=10)!=0
print('PASS rejected invoice mismatch')
p,second=launch(5000)
assert first!=second
r=send(5000,second)
assert r.returncode==0,r.stderr
assert p.wait(timeout=10)==0
data=json.loads(r.stdout)
assert data['confirmed_height']==4 and data['net_received']==5000
print('PASS new session and independent commands',data)
assert send(5000,second).returncode!=0
print('PASS closed session cannot be reused')
