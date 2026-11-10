'use strict';

// template for honeypot's MITM config
// make_config.sh fills in workstation1,172.20.0.11, and 10001 placeholders

module.exports = {
  local: false,
  debug: true,
  container: {
    ipAddress: '172.20.0.11',
    name: 'workstation1',
    mountPath: {
      prefix: '/var/snap/lxd/common/mntns/var/snap/lxd/common/lxd/storage-pools/default/containers/',
      suffix: 'rootfs'
    }
  },
  logging: {
    streamOutput: '/root/MITM_data/workstation1/sessions',
    loginAttempts: '/root/MITM_data/workstation1/login_attempts',
    logins: '/root/MITM_data/workstation1/logins',
    lifecycleEvents: '/root/MITM_data/workstation1/events.jsonl'
  },
  server: {
    maxAttemptsPerConnection: 6,
    listenIP: '0.0.0.0',
    listenPort: 10001,
    identifier: 'SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2',
    bannerFile: ''
  },
  autoAccess: {
    enabled: true,
    cacheSize: 5000,
    lockToFirstAttacker: true, // one attacker at a time
    postAccessScript: null,
    barrier: {
      normalDist: {
        enabled: false,
        mean: 6,
        standardDeviation: 1,
      },
      fixed: {
        enabled: true,
        upperLimit: false,
        attempts: 3,
      },
    }
  }
};
