const dns = require('node:dns/promises');
const net = require('node:net');

// Blokir alamat internal supaya server tidak bisa disalahgunakan
const blok = new net.BlockList();
[['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],
 ['172.16.0.0',12],['192.168.0.0',16],['198.18.0.0',15],['224.0.0.0',3]]
  .forEach(([ip, p]) => blok.addSubnet(ip, p, 'ipv4'));
const publik6 = new net.BlockList();
publik6.addSubnet('2000::', 3, 'ipv6');

async function aman(url) {
  if (!['http:', 'https:'].includes(url.protocol)) return false;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const list = await dns.lookup(host, { all: true });
  return list.every(({ address, family }) =>
    family === 4 ? !blok.check(address, 'ipv4') : publik6.check(address, 'ipv6'));
}

module.exports = async (req, res) => {
  const jejak = [];
  try {
    let url = new URL(req.query.url);
    for (let i = 0; i < 10; i++) {
      if (!(await aman(url))) return res.status(400).json({ error: 'Link tidak diizinkan.', jejak });
      jejak.push(url.href);
      const r = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(5000) });
      await r.body?.cancel();
      const next = r.headers.get('location');
      if (r.status < 300 || r.status >= 400 || !next) return res.json({ jejak });
      url = new URL(next, url);
    }
    res.json({ error: 'Redirect terlalu banyak.', jejak });
  } catch {
    res.status(400).json({ error: 'Link tidak bisa diperiksa.', jejak });
  }
};
