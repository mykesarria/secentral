import type { DhcpLease } from './types'

export const dhcpLeases: DhcpLease[] = [
  {
    hostname: 'desktop-alice',
    ip: '192.168.1.101',
    mac: 'aa:bb:cc:11:22:33',
    expiresIn: '23h 12m',
    static: true,
  },
  {
    hostname: 'laptop-bob',
    ip: '192.168.1.102',
    mac: 'dd:ee:ff:44:55:66',
    expiresIn: '11h 45m',
    static: false,
  },
  {
    hostname: 'iphone-carol',
    ip: '192.168.1.150',
    mac: '11:22:33:aa:bb:cc',
    expiresIn: '5h 02m',
    static: false,
  },
  {
    hostname: 'rpi-server',
    ip: '192.168.1.10',
    mac: 'b8:27:eb:12:34:56',
    expiresIn: '∞',
    static: true,
  },
  {
    hostname: 'smart-tv',
    ip: '192.168.1.200',
    mac: 'fc:77:74:ab:cd:ef',
    expiresIn: '8h 33m',
    static: false,
  },
  {
    hostname: 'alexa-1',
    ip: '192.168.1.201',
    mac: '44:65:0d:11:22:33',
    expiresIn: '6h 19m',
    static: false,
  },
  {
    hostname: 'printer-hp',
    ip: '192.168.1.50',
    mac: '3c:d9:2b:ab:cd:ef',
    expiresIn: '∞',
    static: true,
  },
  {
    hostname: 'workstation',
    ip: '192.168.1.103',
    mac: '00:1a:2b:3c:4d:5e',
    expiresIn: '22h 01m',
    static: false,
  },
]
