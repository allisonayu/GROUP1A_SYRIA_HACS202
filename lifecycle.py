#!/usr/bin/env python3
import datetime as dt
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
FIELDS = ['data','exports','state','assignments','cycle_file','idle','session','duration','min_free','email','snapshot','tickets']

def config():
    script = 'source "$1"; printf "%s\\0" "${CONTAINERS[@]}" "${CONTAINER_IPS[@]}" "$DATA_DIR" "$EXPORT_DIR" "$STATE_DIR" "$ASSIGNMENTS_FILE" "$CYCLE_FILE" "$IDLE_TIMEOUT" "$SESSION_TIMEOUT" "$CYCLE_TIMEOUT" "$MIN_FREE_MB" "$ALERT_EMAIL" "$SNAPSHOT_NAME" "$TICKETS_DIR"'
    values = subprocess.check_output(['bash','-c',script,'_',str(ROOT/'honeypot_setup/config.sh')]).decode().split('\0')[:-1]
    assert len(values) == 20 and len(set(values[:4])) == 4
    result = dict(zip(FIELDS, values[8:])); result['names']=values[:4]; result['ips']=values[4:8]
    for field,key in [('idle','HACS_IDLE_TIMEOUT'),('session','HACS_SESSION_TIMEOUT'),('duration','HACS_CYCLE_TIMEOUT')]:
        result[field]=os.environ.get(key,result[field])
        assert int(result[field])>0
    return result

C = config()
STATE = Path(C['state'])
DATA = Path(C['data'])
COLLECT = ROOT/'honeypot_setup/data_collection'
STOP = False

def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds')

def write_json(path, value):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    tmp=path.with_name(path.name+'.tmp'); tmp.write_text(json.dumps(value,indent=2)+'\n'); os.replace(tmp,path)

def log(message, name='group'):
    text=f'{stamp()} {name}: {message}'
    print(text,flush=True)
    path=DATA/'lifecycle'/f'{name}.log'; path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('a') as out: out.write(text+'\n')

def run(*args, **kw):
    return subprocess.run(list(map(str,args)),check=True,timeout=kw.pop('timeout',45),**kw)

def cycle_dir():
    number=Path(C['cycle_file']).read_text().strip()
    assert number.isdigit() and int(number)>0
    return DATA/f'cycle_{number}'

def proc_start(pid):
    try:return Path(f'/proc/{pid}/stat').read_text().rpartition(')')[2].split()[19]
    except (FileNotFoundError,IndexError):return None

def start_extra(name, out):
    assert name in C['names']
    out=Path(out); host=Path('/root/containers')/name/'rootfs'
    watched=host/C['tickets'].lstrip('/')
    write_json(out/'instrumentation.json',{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'lifecycle.py',ROOT/'reset_honeypot.sh',ROOT/'ticket_generator.py',Path('/root/honeypots/MITM/mitm/index.js')]})
    write_json(out/'network-start.json',json.loads(subprocess.check_output(['lxc','query','/1.0/instances/'+name+'/state'],text=True)).get('network'))
    key='hp_'+name
    for path,permissions,label in [(watched,'rwa',key),(host/'usr/bin','x',key+'_exec')]:
        run('auditctl','-w',path,'-p',permissions,'-k',label)
    handle=(out/'files.log').open('a')
    child=subprocess.Popen(['inotifywait','-m','-r','-e','open,access,modify,attrib,close_write,create,delete,move','--timefmt','%FT%T%z','--format','%T|%e|%w%f',str(watched)],stdout=handle,stderr=subprocess.STDOUT,close_fds=True)
    handle.close(); time.sleep(.3)
    if child.poll() is not None:raise RuntimeError('file monitor failed for '+name)
    write_json(out/'extra.json',{'pid':child.pid,'start':proc_start(child.pid),'since':time.time()-1,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'key':key,'root':str(host)})

def stop_extra(directory):
    for name in C['names']:
        out=Path(directory)/name; meta=out/'extra.json'
        if not meta.exists():continue
        info=json.loads(meta.read_text());pid=info['pid']
        if info.get('boot',Path('/proc/sys/kernel/random/boot_id').read_text().strip())==Path('/proc/sys/kernel/random/boot_id').read_text().strip() and proc_start(pid)==info['start']:
            os.kill(pid,signal.SIGTERM)
            for _ in range(20):
                if proc_start(pid)!=info['start']:break
                time.sleep(.1)
        since=dt.datetime.fromtimestamp(info['since'])
        with (out/'audit.raw').open('wb') as handle:
            result=subprocess.run(['ausearch','-k',info['key'],'-ts',since.strftime('%m/%d/%Y'),since.strftime('%H:%M:%S'),'--raw'],stdout=handle,stderr=subprocess.PIPE)
            if result.returncode not in (0,1):raise RuntimeError(result.stderr.decode())
        with (out/'exec-audit.raw').open('wb') as handle:
            result=subprocess.run(['ausearch','-k',info['key']+'_exec','-ts',since.strftime('%m/%d/%Y'),since.strftime('%H:%M:%S'),'--raw'],stdout=handle,stderr=subprocess.PIPE)
            if result.returncode not in (0,1):raise RuntimeError(result.stderr.decode())
        run('auditctl','-D','-k',info['key'])
        if not (out/'system.log').exists():
            with (out/'system.log').open('wb') as handle:
                run('lxc','exec',name,'--','journalctl','-b','--no-pager','--output=short-iso',stdout=handle,stderr=subprocess.STDOUT)
        if not (out/'network-end.json').exists():write_json(out/'network-end.json',json.loads(subprocess.check_output(['lxc','query','/1.0/instances/'+name+'/state'],text=True)).get('network'))
        meta.rename(out/'extra.finished.json')

def verify_backup():
    meta=json.loads((STATE/'initial-backup.json').read_text())
    archive=Path(meta['archive'])
    assert archive.is_file() and hashlib.sha256(archive.read_bytes()).hexdigest()==meta['sha256']
    assert str(archive).startswith(C['exports']+'/bootstrap_')
    run('gzip','-t',archive)
    for name in C['names']:
        run('lxc','config','show',name+'/'+meta['snapshot'],stdout=subprocess.DEVNULL)
    log('initial state backup verified')

def status():
    if (STATE/'reset-in-progress').exists():
        report={'time':stamp(),'problems':[],'maintenance':'group reset','email':C['email'],'mail_transport':shutil.which('sendmail')}
        write_json(STATE/'health.json',report)
        return report
    problems=[]
    if shutil.disk_usage(DATA).free//1048576<int(C['min_free']):problems.append('low disk space')
    for name in C['names']:
        result=subprocess.run(['lxc','list','^'+name+'$','-c','s','--format','csv'],capture_output=True,text=True)
        if result.stdout.strip()!='RUNNING' and not (cycle_dir()/name/'leave_reason').exists():problems.append(name+' is not running')
    directory=cycle_dir()
    if (directory/'pids.txt').exists():
        for value in (directory/'pids.txt').read_text().split():
            if not value.isdigit() or proc_start(int(value)) is None:problems.append('collector process missing: '+value)
    audit=subprocess.run(['auditctl','-s'],capture_output=True,text=True)
    if audit.returncode:problems.append('audit status unavailable')
    elif any(line.startswith('lost ') and int(line.split()[1])>0 for line in audit.stdout.splitlines()):problems.append('kernel audit events lost')
    report={'time':stamp(),'problems':problems,'email':C['email'],'mail_transport':shutil.which('sendmail')}
    write_json(STATE/'health.json',report)
    if problems:
        out=STATE/'alerts';out.mkdir(exist_ok=True)
        path=out/(str(time.time_ns())+'.json');write_json(path,report)
        if report['mail_transport']:
            message='To: '+C['email']+'\nSubject: Honeypot health alert\n\n'+'\n'.join(problems)+'\n'
            run(report['mail_transport'],'-t',input=message.encode())
        log('health check: '+', '.join(problems))
    return report

class Sessions:
    def __init__(self,names,now):
        self.state={name:{'active':{},'first':None,'seen':False,'ended':False,'reason':None,'last':now,'offset':0} for name in names}
    def event(self,name,event,now):
        s=self.state[name];sid=event.get('session')
        if event['event']=='authenticated':
            if s['first'] is None:s['first']=now
            s['active'][sid]=now;s['seen']=True;s['last']=now
        elif event['event']=='activity' and sid in s['active']:s['last']=now
        elif event['event']=='disconnected' and sid in s['active']:
            del s['active'][sid]
            if not s['active']:s['ended']=True;s['reason']='attacker left'
    def evaluate(self,name,now,idle,limit):
        s=self.state[name]
        if s['active'] and now-s['first']>=limit:return 'session timeout'
        if s['active'] and now-s['last']>=idle:return 'idle timeout'
        return s['reason'] if s['ended'] else None
    def ready(self):
        return any(s['ended'] for s in self.state.values()) and not any(s['active'] for s in self.state.values())

def end_container(name,reason,out):
    (out/'leave_reason').write_text(reason+'\n')
    write_json(out/'session-end.json',{'time':time.time(),'reason':reason})
    log(reason,name)
    run('lxc','exec',name,'--','systemctl','stop','ssh')
    subprocess.run(['lxc','exec',name,'--','pkill','-TERM','-x','sshd'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    events=Path('/root/MITM_data')/name/'events.jsonl'
    for _ in range(100):
        text=events.read_text() if events.exists() else ''
        lines=text.splitlines() if text.endswith('\n') else text.splitlines()[:-1]
        entries=[json.loads(line) for line in lines]
        authenticated={e['session'] for e in entries if e.get('event')=='authenticated'}
        closed={e['session'] for e in entries if e.get('event')=='recording_closed'}
        if authenticated<=closed:break
        time.sleep(.1)
    else:raise RuntimeError(name+' recording did not finish; refusing reset')
    subprocess.run(['screen','-S','mitm_'+name,'-X','quit'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    with (out/'system.log').open('wb') as handle:
        run('lxc','exec',name,'--','journalctl','-b','--no-pager','--output=short-iso',stdout=handle,stderr=subprocess.STDOUT)
    write_json(out/'network-end.json',json.loads(subprocess.check_output(['lxc','query','/1.0/instances/'+name+'/state'],text=True)).get('network'))
    run('lxc','stop',name)

def monitor():
    directory=cycle_dir(); tracker=Sessions(C['names'],time.monotonic());started=time.monotonic();last_health=started
    while not STOP:
        now=time.monotonic()
        if now-last_health>=60:
            report=status();last_health=now
            if report['problems']:
                for name,s in tracker.state.items():
                    if not s['ended']:
                        reason='health failure: '+', '.join(report['problems'])
                        end_container(name,reason,directory/name);s['ended']=True;s['active']={};s['reason']=reason
                write_json(directory/'health-failure.json',report)
        for name,s in tracker.state.items():
            if s['ended']:continue
            path=Path('/root/MITM_data')/name/'events.jsonl'
            if path.exists():
                with path.open() as handle:
                    handle.seek(s['offset'])
                    while True:
                        position=handle.tell();line=handle.readline()
                        if not line:break
                        if not line.endswith('\n'):handle.seek(position);break
                        tracker.event(name,json.loads(line),now)
                    s['offset']=handle.tell()
            reason=tracker.evaluate(name,now,int(C['idle']),int(C['session']))
            if reason:
                end_container(name,reason,directory/name)
                s['ended']=True;s['active']={};s['reason']=reason
            elif subprocess.run(['ss','-lntH','sport = :'+str(10001+C['names'].index(name))],capture_output=True,text=True).stdout.strip()=='':
                reason='collector failure'
                end_container(name,reason,directory/name);s['ended']=True;s['active']={};s['reason']=reason
            elif now-started>=int(C['duration']):
                reason='cycle timeout' if not s['active'] else 'session timeout'
                end_container(name,reason,directory/name);s['ended']=True;s['active']={};s['reason']=reason
        write_json(directory/'lifecycle.json',tracker.state)
        if tracker.ready():break
        time.sleep(1)
    for name,s in tracker.state.items():
        if not s['ended']:end_container(name,'service stopped' if STOP else 'group reset; no active session',directory/name)
    (directory/'collectors-ready').unlink(missing_ok=True)
    run(COLLECT/'export_logs.sh',timeout=90)

def main_loop():
    global STOP
    STATE.mkdir(exist_ok=True,parents=True)
    lock=(STATE/'lifecycle.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    signal.signal(signal.SIGTERM,lambda *_:set_stop());signal.signal(signal.SIGINT,lambda *_:set_stop())
    while not STOP:
        directory=cycle_dir()
        pending=STATE/'reset-in-progress'
        if pending.exists() and Path(C['assignments']).exists():
            rows=[line.split('\t') for line in Path(C['assignments']).read_text().splitlines()]
            current=Path(C['cycle_file']).read_text().strip()
            if len(rows)==4 and all(row[3]==current for row in rows):
                for name,level,count,number in rows:
                    assert name in C['names']
                    actual=subprocess.check_output(['lxc','exec',name,'--','find',C['tickets'],'-maxdepth','1','-type','f','-name','*.json','-printf','.'])
                    assert len(actual)==int(count)
                    run('lxc','exec',name,'--','systemctl','is-active','--quiet','ssh')
                for name in C['names']:(STATE/(name+'.exported')).unlink(missing_ok=True)
                pending.unlink();log('finished reset commit recovery')
        if directory.exists():
            for name in C['names']:
                out=directory/name;out.mkdir(exist_ok=True,parents=True)
                if not (out/'info.txt').exists():
                    rows=[line.split('\t') for line in Path(C['assignments']).read_text().splitlines()]
                    row=next(row for row in rows if row[0]==name)
                    (out/'info.txt').write_text('container: '+name+'\npii level: '+row[1]+'\ntickets: '+row[2]+'\nrecovered incomplete collection\n')
                if not (out/'leave_reason').exists():(out/'leave_reason').write_text('service recovery\n')
            run(COLLECT/'export_logs.sh',timeout=90)
            run(ROOT/'reset_honeypot.sh','--all',timeout=600)
        elif not Path(C['assignments']).exists():
            run(ROOT/'reset_honeypot.sh','--initialize',timeout=600)
        else:
            rows=[line.split('\t') for line in Path(C['assignments']).read_text().splitlines()]
            current=Path(C['cycle_file']).read_text().strip()
            if any(row[3]!=current for row in rows):run(ROOT/'reset_honeypot.sh','--all',timeout=600)
        if status()['problems']:raise RuntimeError('health check failed')
        run(COLLECT/'start_collectors.sh',timeout=90)
        directory=cycle_dir();(directory/'boot_id').write_text(Path('/proc/sys/kernel/random/boot_id').read_text())
        shutil.copy2(C['assignments'],directory/'assignments.tsv')
        (directory/'collectors-ready').write_text(stamp()+'\n')
        log('recording cycle '+directory.name)
        for name in C['names']:log('waiting for attacker',name)
        monitor()
        if not STOP:run(ROOT/'reset_honeypot.sh','--all',timeout=600)

def set_stop():
    global STOP
    STOP=True

if __name__=='__main__':
    action=sys.argv[1]
    if action=='run':main_loop()
    elif action=='start-extra':start_extra(sys.argv[2],sys.argv[3])
    elif action=='stop-extra':stop_extra(sys.argv[2])
    elif action=='verify-initial-backup':verify_backup()
    elif action=='health':print(json.dumps(status()))
    else:raise SystemExit('unknown action')
