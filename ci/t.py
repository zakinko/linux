# Compare what the kernel gives with a model of the ACL and its limits.
import os,random,struct,subprocess,sys,time
UO,U,GO,G,M,O,LU,LG=1,2,4,8,16,32,64,128
OWN,OG=2101,2201
WHO=[(2101,[]),(2101,[2202]),(2102,[]),(2102,[2201]),(2102,[2202,2203]),(2103,[2201]),(2103,[2202]),
 (2103,[2203]),(2103,[2201,2202]),(2103,[2201,2202,2203]),(2104,[]),(2104,[2203])]
XA='system.posix_acl_access'; XD='system.posix_acl_default'
def pack(e): return struct.pack('<I',2)+b''.join(struct.pack('<HHI',t,p,i&0xffffffff) for t,p,i in e)
def unpack(b): return [struct.unpack_from('<HHI',b,o) for o in range(4,len(b),8)]
def rnd(limits=True):
    r=random.randrange
    e=[(UO,r(8),-1)]+[(U,r(8),u) for u in (2102,2103) if r(3)==0]+[(GO,r(8),-1)]+[(G,r(8),g) for g in (2202,2203) if r(2)]
    e+=[(M,r(8),-1),(O,r(8),-1)]
    if limits:
        e+=[(LU,r(8),u) for u in (2101,2102,2103,2104) if r(3)==0]+[(LG,r(8),g) for g in (2201,2202,2203) if r(2)]
    return e
def model(e,uid,gs,want):
    d={t:p for t,p,i in e}
    if uid==OWN: return d[UO]&want==want
    us=[p for t,p,i in e if t==U and i==uid]
    gr=[p for t,p,i in e if (t==GO and OG in gs) or (t==G and i in gs)]
    if us: ok=us[0]&d[M]&want==want
    elif gr: ok=any(p&d[M]&want==want for p in gr)
    else: ok=d[O]&want==want
    return ok and all(p&want==want for t,p,i in e if (t==LU and i==uid) or (t==LG and i in gs))
def probe(files,uid,gs):
    r,w=os.pipe(); pid=os.fork()
    if pid==0:
        os.setgroups(gs); os.setresgid(2300,2300,2300); os.setresuid(uid,uid,uid); out=bytearray()
        for f in files:
            v=0
            try: os.close(os.open(f,os.O_RDONLY))
            except OSError as x:
                if x.errno==22: out+=struct.pack('<H',0xffff); continue
            for n,fl in enumerate((os.O_RDONLY,os.O_WRONLY,os.O_RDWR)):
                try: os.close(os.open(f,fl)); v|=1<<n
                except PermissionError: pass
            for want in range(1,8):
                if os.access(f,want): v|=1<<(2+want)
            out+=struct.pack('<H',v)
        os.close(r); os.write(w,bytes(out)); os._exit(0)
    os.close(w); b=b''
    while (c:=os.read(r,65536)): b+=c
    os.close(r); assert os.waitpid(pid,0)[1]==0; return struct.unpack('<%dH'%len(files),b)
def expect(e,uid,gs):
    v=0
    for n,k in enumerate((4,2,6)): v|=model(e,uid,gs,k)<<n
    for w in range(1,8): v|=model(e,uid,gs,w)<<(2+w)
    return v
bad=0
def say(ok,m):
    global bad
    print(('PASS: ' if ok else 'FAIL: ')+m,flush=True); bad+=not ok
def fuzz(name,d,via=None,opt=''):
    # opt: nolimits, or setvia to store the ACL through the other mount.
    n=600; random.seed(7); via=via or d; os.umask(0); acls=[]; fs=[]
    for i in range(n):
        f='%s/f%d'%(d,i); open(f,'w').close(); os.chown(f,OWN,OG); e=rnd(opt!='nolimits')
        os.setxattr('%s/f%d'%(via if opt=='setvia' else d,i),XA,pack(e))
        if i%2:                              # chmod: owner, mask and other follow
            m=random.randrange(512)
            if i%4==1: m&=0o707              # and often with an empty group
            os.chmod(f,m); e=[(t,{UO:m>>6,M:m>>3&7,O:m&7}.get(t,p),x) for t,p,x in e]
        acls.append(e); fs.append('%s/f%d'%(via,i))
    wide=narrow=c=0; ex=[]
    for i,e in enumerate(acls):
        if unpack(os.getxattr('%s/f%d'%(d,i),XA))!=[(t,p,x&0xffffffff) for t,p,x in e] and len(ex)<4: ex.append('stored ACL differs: %s'%e)
    for uid,gs in WHO:
        for e,got in zip(acls,probe(fs,uid,gs)):
            w=expect(e,uid,gs); c+=10
            if opt=='nfs': got&=0x5f; w&=0x5f    # the server is asked for r, w and x one by one
            wide+=bin(got&~w).count('1'); narrow+=bin(w&~got).count('1')
            if got!=w and len(ex)<4: ex.append('%s %s got %x want %x'%((uid,gs),e,got,w))
    say(not wide and not narrow and not ex,'%s: %d checks, too much %d, too little %d'%(name,c,wide,narrow))
    for x in ex: print('   ',x)
    for i in range(n): os.unlink('%s/f%d'%(d,i))
def refuse(d):
    f=d+'/r'; open(f,'w').close(); b=[(UO,6,-1),(GO,4,-1)]
    for name,e in (('no mask',b+[(O,4,-1),(LG,4,2202)]),('before other',b+[(M,7,-1),(LG,4,2202),(O,4,-1)]),
      ('group before user',b+[(M,7,-1),(O,4,-1),(LG,4,2202),(LU,4,2102)]),
      ('bad bits',b+[(M,7,-1),(O,4,-1),(LG,8,2202)]),('bad id',b+[(M,7,-1),(O,4,-1),(LG,4,-1)])):
        try: os.setxattr(f,XA,pack(e)); say(False,'accepted: '+name)
        except OSError as x: say(x.errno==22,'refused: '+name)
    os.unlink(f)
def unsupported(d,*err):
    f=d+'/u'; open(f,'w').close()
    try: os.setxattr(f,XA,pack(BASE)); say(False,'limits accepted: '+d)
    except OSError as x: say(x.errno in map(int,err),'limits refused: %s errno %d'%(d,x.errno))
    os.unlink(f)
BASE=[(UO,6,-1),(GO,6,-1),(M,7,-1),(O,4,-1),(LU,0,2104),(LG,4,2202)]
def inherit(d):
    p=d+'/dir'; os.umask(0); os.mkdir(p,0o777); os.setxattr(p,XD,pack(BASE))
    f=p+'/f'; os.close(os.open(f,os.O_CREAT|os.O_WRONLY,0o664)); os.chown(f,OWN,OG); os.mkdir(p+'/s')
    say(unpack(os.getxattr(f,XA))[-2:]==BASE[-2:],'inherited by a file: '+d)
    say(os.getxattr(p+'/s',XD)==pack(BASE),'inherited by a directory: '+d)
    a,b,c=(probe([f],*w)[0]&7 for w in ((2103,[2201]),(2103,[2201,2202]),(2104,[])))
    say((a,b,c)==(7,1,0),'and it works: %x %x %x'%(a,b,c))
def nfs4view(d,via):
    # What nfsd shows for the ACL, judged by the algorithm of RFC 8881 6.2.1.
    random.seed(11); wrong=n=0; ex=''
    for i in range(80):
        f='%s/v%d'%(d,i); open(f,'w').close(); os.chown(f,OWN,OG); e=rnd(); os.setxattr(f,XA,pack(e))
        t=subprocess.run(['nfs4_getfacl','%s/v%d'%(via,i)],capture_output=True,text=True).stdout
        aces=[l.split(':') for l in t.splitlines() if l[:2] in ('A:','D:')]
        for uid,gs in WHO:
            for bit,ch in ((4,'r'),(2,'w'),(1,'x')):
                r=False
                for ty,fl,who,perm in aces:
                    who=who.split('@')[0]
                    hit=(who=='EVERYONE' or (who=='OWNER' and uid==OWN) or (who=='GROUP' and OG in gs) or
                         (who.isdigit() and int(who) in (gs if 'g' in fl else [uid])))
                    if hit and ch in perm: r=ty=='A'; break
                n+=1
                if r!=model(e,uid,gs,bit): wrong+=1; ex=ex or '%s %s %s %s\n%s'%(uid,gs,ch,e,t)
        os.unlink(f)
    say(not wrong,'NFSv4 ACL that nfsd shows: %d checks, %d wrong'%(n,wrong))
    if ex: print(ex)
def shifted(name,d,via):
    # A limit has to be mapped like the entry for a user or a group.
    f=d+'/m'; open(f,'w').close()
    os.setxattr(f,XA,pack([(UO,6,-1),(U,6,2102),(GO,4,-1),(G,6,2202),(M,7,-1),(O,4,-1),(LU,4,2102),(LG,4,2202)]))
    i={t:x for t,p,x in unpack(os.getxattr(via+'/m',XA))}
    say(i[U]==i[LU]!=2102 and i[G]==i[LG]!=2202,'%s: ids %s'%(name,i)); a=probe([via+'/m'],i[U],[])[0]
    say(a&7==1,'%s: access %x'%(name,a)); os.unlink(f)
def speed(d,what):
    os.umask(0); f=d+'/speed'; open(f,'w').close(); os.chown(f,OWN,OG)
    small=[(UO,6,-1),(GO,4,-1),(G,4,2202),(M,7,-1),(O,4,-1)]; sets={'mode only':None,'ACL of 5':small}
    if what!='base':
        for n in (1,8,32): sets['ACL of 5, %d limits'%n]=small+[(LG,0,5000+i) for i in range(n)]
    for k,e in sets.items():
        if e: os.setxattr(f,XA,pack(e))
        r,w=os.pipe(); pid=os.fork()
        if pid==0:
            os.setgroups([2202]); os.setresgid(2300,2300,2300); os.setresuid(2103,2103,2103); best=9e9
            assert os.access(f,4)
            for _ in range(15):
                t=time.perf_counter()
                for _ in range(20000): os.access(f,4)
                best=min(best,time.perf_counter()-t)
            os.write(w,b'%d'%(best/20000*1e9)); os._exit(0)
        os.close(w); os.waitpid(pid,0); print('SPEED: %-6s %-5s %-22s %s ns for access(2)'%(what,d,k,os.read(r,99).decode()),flush=True); os.close(r)
    os.unlink(f)
def image(d):
    f=d+'/keep'; open(f,'w').write('x'); os.chown(f,OWN,OG); os.setxattr(f,XA,pack(BASE))
def look(d):
    f=d+'/keep'
    try: x=unpack(os.getxattr(f,XA))
    except OSError as e: x=e
    print('LOOK:',d,'xattr',x)
    for uid,gs in ((2101,[]),(2103,[2201]),(2103,[2201,2202]),(2104,[]),(2105,[])):
        a=probe([f],uid,gs)[0]; a='refused, EINVAL' if a==0xffff else '%x'%(a&7)
        print('LOOK:   ',uid,gs,'open r/w/rw bits',a,flush=True)
if __name__=='__main__':
    for a in sys.argv[1:]:
        fn,*x=a.split(','); globals()[fn](*x)
    sys.exit(bad>0)
