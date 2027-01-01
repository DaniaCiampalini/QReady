const crypto = require('crypto');
const { createHash: hashIt, createCipheriv } = require('node:crypto');

const md = hashIt('md5');
const cipher = createCipheriv('aes-128-cbc', key, iv);
const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const signer = crypto.createSign('SHA256');
const webKey = await window.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
