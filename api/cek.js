const dns = require('node:dns/promises');
const net = require('node:net');
const http = require('node:http');
const https = require('node:https');

const blocked4 = new net.BlockList();
[
  ['0.0.0.0',8], ['10.0.0.0',8], ['100.64.0.0',10], ['127.0.0.0',8],
  ['169.254.0.0',16], ['172.16.0.0',12], ['192.0.0.0',24],
  ['192.0.2.0',24], ['192.168.0.0',16], ['198.18.0.0',15],
  ['198.51.100.0',24], ['203.0.113.0',24], ['224.0.0.0',4], ['240.0.0.0',4]
].forEach(([ip, prefix]) => blocked4.addSubnet(ip, prefix, 'ipv4'));

const global6 = new net.BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const blocked6 = new net.BlockList();
['2001:db8::/32', '2001::/23', '2002::/16', '3fff::/20'].forEach((cidr) => {
  const [ip, prefix] = cidr.split('/');
  blocked6.addSubnet(ip, Number(prefix), 'ipv6');
});

function isPublicAddress(address, family) {
  if (family === 4) return !blocked4.check(address, 'ipv4');
  if (family === 6) return global6.check(address, 'ipv6') && !blocked6.check(address, 'ipv6');
  return false;
}

async function resolvePublic(hostname) {
  const literalFamily = net.isIP(hostname);
  const records = literalFamily
    ? [{ address: hostname, family: literalFamily }]
    : await dns.lookup(hostname, { all: true, verbatim: true });
  if (!records.length || records.some(({ address, family }) => !isPublicAddress(address, family))) {
    throw new Error('Host tidak mengarah ke alamat publik yang diizinkan.');
  }
  return records[0];
}

function requestOnce(url, pinnedAddress) {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === 'https:' ? https : http;
    const port = url.port || (url.protocol === 'https:' ? 443 : 80);
    const options = {
      protocol: url.protocol,
      hostname: url.hostname,
      port,
      path: `${url.pathname}${url.search}`,
      method: 'GET',
      headers: { 'user-agent': 'CekLink-Redirect-Checker/1.0', accept: '*/*', connection: 'close' },
      timeout: 6000,
      // Pakai IP yang sudah divalidasi agar DNS tidak di-resolve ulang saat koneksi.
      lookup: (_hostname, _options, callback) => callback(null, pinnedAddress.address, pinnedAddress.family),
      maxHeaderSize: 16 * 1024
    };
    const req = transport.request(options, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode || 0, location: res.headers.location || null }));
    });
    req.on('timeout', () => req.destroy(new Error('Waktu koneksi habis.')));
    req.on('error', reject);
    req.end();
  });
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'GET') return res.status(405).json({ error: 'Metode tidak didukung.' });

  const raw = typeof req.query.url === 'string' ? req.query.url : '';
  if (!raw || raw.length > 2048) return res.status(400).json({ error: 'Masukkan URL yang valid (maksimal 2048 karakter).' });

  const jejak = [];
  const visited = new Set();
  let previewUrl = null;
  try {
    let current = new URL(raw);
    if (!['http:', 'https:'].includes(current.protocol) || current.username || current.password) {
      return res.status(400).json({ error: 'Hanya URL HTTP/HTTPS tanpa kredensial yang diizinkan.', jejak });
    }

    for (let step = 0; step < 15; step++) {
      current.hash = '';
      if (visited.has(current.href)) return res.status(200).json({ error: 'Redirect berulang terdeteksi (loop).', jejak, selesai: false });
      visited.add(current.href);

      const pinnedAddress = await resolvePublic(current.hostname);
      // Hanya URL yang lolos validasi alamat publik yang boleh ditawarkan sebagai preview.
      previewUrl = current.href;
      const result = await requestOnce(current, pinnedAddress);
      jejak.push({ url: current.href, status: result.status });

      if (result.status >= 300 && result.status < 400 && result.location) {
        const next = new URL(result.location, current);
        if (!['http:', 'https:'].includes(next.protocol) || next.username || next.password) {
          return res.status(200).json({ error: 'Redirect menuju skema atau URL yang tidak diizinkan.', jejak, selesai: false });
        }
        current = next;
        continue;
      }

      return res.status(200).json({ jejak, selesai: true });
    }
    return res.status(200).json({ error: 'Batas 15 redirect tercapai. Rantai mungkin masih berlanjut.', jejak, selesai: false });
  } catch (error) {
    const message = error.message === 'Host tidak mengarah ke alamat publik yang diizinkan.'
      ? 'Host tujuan tidak diizinkan demi keamanan.'
      : 'Tautan tidak dapat diperiksa. Situs mungkin memblokir pemeriksaan otomatis atau membutuhkan verifikasi/interaksi.';
    return res.status(400).json({ error: message, jejak, selesai: false, ...(previewUrl ? { previewUrl } : {}) });
  }
};
