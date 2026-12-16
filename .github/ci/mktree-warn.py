import json,subprocess,base64,os,sys
R='repos/zakinko/linux'
def api(path,data=None,method=None):
    cmd=['gh','api',f'{R}/{path}']
    if data is not None:
        cmd+=['--method',method or 'POST','--input','-']
    out=subprocess.run(cmd,input=json.dumps(data).encode() if data is not None else None,capture_output=True,check=True).stdout
    return json.loads(out)
base=api('commits/'+sys.argv[3])
entries=[]
def add(local,remote):
    b=api('git/blobs',{'content':base64.b64encode(open(local,'rb').read()).decode(),'encoding':'base64'})
    entries.append({'path':remote,'mode':'100644','type':'blob','sha':b['sha']})
for f in sorted(os.listdir('.')):
    if f=='warn.yml': add(f,'.github/workflows/warn.yml')
    elif f=='u8.mbox' or os.path.isdir(f): continue
    else: add(f,'.github/ci/'+f)
for f in sorted(os.listdir('series')):
    add('series/'+f,'.github/ci/series/'+f)
for p in sys.argv[4:]: entries.append({'path':p,'mode':'100644','type':'blob','sha':None})
t=api('git/trees',{'base_tree':base['commit']['tree']['sha'],'tree':entries})
c=api('git/commits',{'message':sys.argv[1],'tree':t['sha'],'parents':[base['sha']],
  'author':{'name':'Showta Ishizaki','email':'zakinko@snowrabbit.org'},
  'committer':{'name':'Showta Ishizaki','email':'zakinko@snowrabbit.org'}})
api('git/refs',{'ref':'refs/heads/'+sys.argv[2],'sha':c['sha']})
print(c['sha'], len(entries))
