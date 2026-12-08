#!/usr/bin/env python3
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
from lifecycle import C, ROOT, STATE, log, run, write_json

# run once to save the old setup and make the reset snapshots
if __name__=='__main__':
    if (STATE/'initialized.json').exists():raise SystemExit('already initialized')
    if subprocess.run(['screen','-ls'],capture_output=True,text=True).stdout.find('.mitm_')>=0:raise SystemExit('stop collection before setup')
    STATE.mkdir(exist_ok=True,parents=True)
    # reuse the backup if an earlier setup stopped partway through
    if (STATE/'initial-backup.json').exists():
        from lifecycle import verify_backup
        verify_backup()
        saved=json.loads((STATE/'initial-backup.json').read_text())
        archive=Path(saved['archive']);before=saved['snapshot'];stamp=saved['time']
    else:
        stamp=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        before='before-setup-'+stamp
        archive=Path(C['exports'])/('bootstrap_'+stamp+'.tar.gz')
        archive.parent.mkdir(exist_ok=True,parents=True)
        items=[str(p) for p in [ROOT,Path(C['data']),Path('/root/MITM_data'),Path('/root/master')] if p.exists()]
        run('tar','-czf',archive,*items,timeout=120)
        run('gzip','-t',archive)
        for name in C['names']:
            run('lxc','stop',name,timeout=45)
            run('lxc','snapshot',name,before,timeout=120)
            log('preserved '+before,name)
        write_json(STATE/'initial-backup.json',{'archive':str(archive),'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'snapshot':before,'time':stamp})
    # same HR files on all four workstations
    master=Path('/root/master')
    files={
        'srv/hrdesk/README.txt':'HR Desk\nEmployee service requests are stored in /srv/hrdesk/tickets/open. Closed requests are retained by the service desk.\n',
        'srv/hrdesk/policies/retention.txt':'Employee service records\nKeep active requests in the open queue. Archive completed requests according to the records schedule.\n',
        'etc/hrdesk/service.conf':'service_name=HR Desk\nqueue=/srv/hrdesk/tickets/open\narchive=/srv/hrdesk/tickets/archived\n',
        'var/log/hrdesk/service.log':'2026-10-20T09:00:00Z service initialized\n'}
    for name,text in files.items():
        dest=master/name;dest.parent.mkdir(exist_ok=True,parents=True);dest.write_text(text)
    # set up the ticket path and SSH inside each container
    script='''set -euo pipefail
rm -f /etc/profile.d/cmdlog.sh
chmod 600 /var/log/commands.log
hostnamectl set-hostname hrdesk
sed -i -E 's/workstation[1-4]/hrdesk/g' /etc/hosts
printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' > /etc/ssh/sshd_config.d/00-honeypot.conf
mkdir -p /home/helpdesk/tickets /srv/hrdesk/tickets
rmdir /srv/hrdesk/tickets/open
ln -s /home/helpdesk/tickets /srv/hrdesk/tickets/open
chmod 755 /home/helpdesk /home/helpdesk/tickets
chown -R helpdesk:helpdesk /home/helpdesk/tickets
printf 'HR Desk\nService requests: /srv/hrdesk/tickets/open\n' > /etc/motd
/usr/sbin/sshd -t
systemctl restart ssh
'''
    # give each workstation the same limits and save its baseline
    for name in C['names']:
        run('lxc','config','set',name,'limits.cpu','1')
        run('lxc','config','set',name,'limits.memory','768MiB')
        run('lxc','config','set',name,'limits.processes','256')
        if subprocess.run(['lxc','config','show',name+'/'+C['snapshot']],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:
            if subprocess.check_output(['lxc','list','^'+name+'$','-c','s','--format','csv'],text=True).strip()!='RUNNING':run('lxc','start',name)
            continue
        if subprocess.check_output(['lxc','list','^'+name+'$','-c','s','--format','csv'],text=True).strip()!='RUNNING':run('lxc','start',name)
        for _ in range(120):
            if subprocess.run(['lxc','exec',name,'--','systemctl','is-active','--quiet','ssh']).returncode==0:break
            time.sleep(1)
        else:raise RuntimeError(name+' SSH not ready')
        tar=subprocess.Popen(['tar','-C',str(master),'-cf','-','.'],stdout=subprocess.PIPE)
        result=subprocess.run(['lxc','exec',name,'--','tar','-C','/','--no-overwrite-dir','-xf','-'],stdin=tar.stdout)
        tar.stdout.close()
        if tar.wait()!=0 or result.returncode!=0:raise RuntimeError('template copy failed')
        run('lxc','exec',name,'--','bash','-s',input=script.encode())
        run('lxc','stop',name)
        run('lxc','snapshot',name,C['snapshot'],timeout=120)
        run('lxc','start',name)
        log('common baseline prepared',name)
    if not Path(C['cycle_file']).exists():Path(C['cycle_file']).write_text('1\n')
    # load the first shuffled set of tickets after saving the baselines
    run(ROOT/'reset_honeypot.sh','--initialize',timeout=600)
    write_json(STATE/'initialized.json',{'time':stamp,'backup':str(archive),'baseline':C['snapshot']})
    log('initial randomized cycle prepared')
