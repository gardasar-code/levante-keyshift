// Texts that change when the reader presses something. Everything else is written in index.html. The Russian copy: landing.ru.js.
const TEXT = {
  theme: { light: 'Switch to the light theme', dark: 'Switch to the dark theme' },
  hold: { stop: 'Stop animation', start: 'Start animation' },
  walk: { stop: 'Pause', start: 'Show the path' },
  copy: { idle: 'Copy', done: 'Copied', fail: 'Select the text' },
  bytes: count => count + ' bytes',
  progress: count => count + ' of 40',
  caption: (count, value) => `${count} bytes: the whole record with ${value}, made with test keys`,
  reader: {
    thief: { name: 'Thief', does: 'stole a copy of the database', kms: 'refuses the thief' },
    owner: { name: 'Service', does: 'reads the record', kms: 'unwraps the key' },
  },
  read: {
    thief: [
      'The thief could read the names vault-a and profile-key, but not the data',
      'Letters show what is visible without a key, the rest is bytes. The record key is right here too, but only the KMS can unwrap it.',
    ],
    owner: [
      'The service has read anna@example.com',
      'The KMS unwrapped the record key. The key opened the data and was erased from the SDK buffers at once.',
    ],
  },
  fields: {
    head: [
      'The KS signature, format version and algorithm number',
      'Open to everyone. They tell the SDK how to read the record. It refuses a format it does not know.',
    ],
    route: [
      'Provider vault-a, key profile-key',
      'The names are open but give nothing by themselves. Before reading, the SDK checks the route against the policy.',
    ],
    key: [
      'The key of this record, wrapped by the main key of the KMS',
      'The main key never leaves the KMS. Only someone the KMS has allowed can unwrap this one.',
    ],
    nonce: ['A random number for the cipher', 'Not a secret. It is created anew for every encryption.'],
    data: ['The ciphertext of an email address', 'As long as the data itself: a record does not hide the size.'],
    tag: ['The AES-256-GCM integrity check', 'If even one byte of the data changes or the context is wrong, reading ends with an error.'],
    commit: ['Key commitment, HMAC-SHA256', 'Confirms that the record is being opened with the same key that closed it.'],
  },
  stops: [
    ['1. The key is created in the memory of the service', 'Random, 32 bytes, for this record only. It is never used again.'],
    ['2. The KMS wraps a copy of the key', 'The main key of the KMS wraps the data key. The data itself never gets to the KMS.'],
    [
      '3. The data is encrypted, the open key is erased',
      'The SDK clears its copy of the key. From here on, only the wrapped key travels with the ciphertext.',
    ],
    [
      '4. The key lies next to the data, but wrapped',
      'Whoever takes the record gets ciphertext and a wrapped key. Without the KMS they do not open.',
    ],
    [
      '5. The KMS unwraps the key',
      'Every read calls the KMS: open keys are not cached. Take the rights away from the token, and this service can no longer open the record.',
    ],
    ['6. The key is open again, but not for long', 'The service checks integrity, decrypts the data and erases the key at once.'],
  ],
  who: {
    all: [
      'Different keys, the same code',
      'Every service encrypts on its own side with the built-in SDK. A policy leads it to the key, and the KMS token allows it to use the key.',
    ],
    s0: ['Profiles go to profile-key', 'The code names the purpose, profile.email. It knows neither the key name nor the KMS address.'],
    s1: ['Payments go to payment-key', 'Other data has another key. A leak of one does not open the records under the other.'],
    s2: [
      'Reports cannot open payments',
      'They may read email, but their token has no rights to payment-key: the KMS refuses, and the data stays closed.',
    ],
  },
  key: { allowed: 'key in the KMS', refused: 'the KMS refused' },
  recode: {
    wrap: [
      'The data stays the same, byte for byte',
      'Only the key wrapping changes. That is enough for a planned rotation. A move to another KMS also changes the route. Keyshift changes the wrapping. Going through the database and saving is your code.',
    ],
    full: [
      'A new data key and new ciphertext',
      'You need this if the data key may have been stolen. The application reads the record and writes it again. It does not protect a copy that has already been taken.',
    ],
  },
  layers: {
    none: [
      'The record is closed twice',
      'Two Keyshift calls, two data keys, two KMSs. Reading the record takes both.',
      'took a copy of the records',
    ],
    a: [
      'KMS A opened only the outer layer',
      'KMS B still holds the inner one. You have time to revoke access to KMS A and re-encrypt the records.',
      'a copy of the records and access to KMS A',
    ],
    ab: [
      'Both layers were opened through the KMSs',
      'The cipher is intact, but the attacker came in as the owner. Keep the KMSs apart: different servers, tokens and administrators.',
      'a copy of the records and access to both KMSs',
    ],
    aes: [
      'Two KMSs did not help: the cipher is the same',
      'Nobody got access to a KMS. Both layers use AES-256-GCM, so breaking the cipher tears them together.',
      'a copy of the records, AES is broken',
    ],
    aes2: [
      'AES is broken, ChaCha20 holds',
      'The second cipher protects both the data of the inner layer and the wrapping of its key. For that, KMS B needs a chacha20-poly1305 key.',
      'a copy of the records, AES is broken',
    ],
  },
  layer: { shut: 'closed', key: 'opened with a key', math: 'broken without a key' },
  data: { shut: 'closed', lost: 'read' },
  holds: {
    outer: 'holds the outer layer',
    inner: 'holds the inner layer',
    gave: 'gave the key to the attacker',
    kept: 'gave the key to no one',
  },
  tls: {
    old: {
      title: 'Recorded traffic may be opened one day',
      text: 'A quantum computer will be able to take ordinary TLS key exchange apart, even if the traffic is recorded today. Reading the data itself also takes a copy of the record.',
      verdict: 'Gets through, turn on hybrid exchange',
      computer: 'opened TLS and took the data key',
      tap: 'today, to open it later',
    },
    hybrid: {
      title: 'Recorded traffic stays closed',
      text: 'Opening a hybrid exchange takes breaking both X25519 and ML-KEM. X25519MLKEM768 is chosen by itself where both the platform and the KMS support it, for example Linux with OpenSSL 3.5. Otherwise the connection silently falls back to an ordinary group: Keyshift does not check it by default.',
      verdict: 'Recorded traffic holds',
      computer: 'has not opened the recorded traffic',
      tap: 'gets what cannot be opened',
    },
  },
};
