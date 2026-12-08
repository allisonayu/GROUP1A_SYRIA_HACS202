'use strict';

// template for honeypot's MITM config
// make_config.sh fills in __NAME__,__IP__, and __PORT__ placeholders

module.exports = {
  local: false,
  debug: true,
  container: {
    ipAddress: '__IP__',
    name: '__NAME__',
    mountPath: {
      prefix: '/var/snap/lxd/common/mntns/var/snap/lxd/common/lxd/storage-pools/default/containers/',
      suffix: 'rootfs'
    }
  },
  logging: {
    streamOutput: '/root/MITM_data/__NAME__/sessions',
    loginAttempts: '/root/MITM_data/__NAME__/login_attempts',
    logins: '/root/MITM_data/__NAME__/logins',
    lifecycleEvents: '/root/MITM_data/__NAME__/events.jsonl'
  },
  server: {
    maxAttemptsPerConnection: 6,
    listenIP: '0.0.0.0',
    listenPort: __PORT__,
    identifier: 'SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2',
    bannerFile: ''
  },
  autoAccess: {
    enabled: true,
    passwordOnly: true,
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
        attempts: 1,
      },
    }
  }
};
