#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
meter-offline-verify.py — offline verifier for a carbon-metering sealed record.
No network, no callback, no account, no server. You hold the bytes and the keys.

Credential structure v:3 (strictly paired dual pillar, draft-li-rttp-iqa-addressing-04 §4.4 / §7):
  rttp://<guest|registered>.tanzuji.iqa derives a 16-octet ROUTE_SHARD which is
  the subject of iqa://<ROUTE_SHARD>.forge.iqa; canonical_digest commits the bytes.
Legacy v:1 / v:2 receipts are verified on their own path and never mixed with v:3.

Usage:
  python3 verify_meter_offline.py --demo            # verify bundled real example (legacy)
  python3 verify_meter_offline.py <receipt.json>    # verify a receipt you downloaded

This is a demonstration artifact. It provides no carbon accounting, certification,
trading, or data service of any kind.
"""
import sys, os, json, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519 as E

ROOT_PUB = bytes.fromhex('80d93f1f86f0c5ce2d96cb6b8de758db749fcc3eaea5e6fab74b09a10507fd08')
CRED_V3 = {
 "intent_template": "rttp://*.tanzuji.iqa",
 "kind": "organ-authorization-credential",
 "role": "forge",
 "root_epoch": "2026-12",
 "root_fp": "f8374788dde0036a",
 "scope": "tanzuji/*",
 "scoped_pub": "5464f7f7c667523025e291f6637ba24ca95c8daa0960e2cca8a23ca2d3db2eaf",
 "seq_alloc": [
  1,
  10000
 ],
 "serial": "tanzuji-2026-12-24-v3-01",
 "sig": "bafc217dbd484b1d73271a04678069e03d1f21190d48e91f0468e03ee41888558051c67d639a92fee81a8e5afb1f9bba7fb0c809856e20c7f434ccad86381304",
 "v": 3,
 "valid_from": "2026-12-24T00:00:00Z",
 "valid_until": "2027-06-21T00:00:00Z"
}
CRED_V2 = {
 "kind": "organ-authorization-credential", "role": "forge",
 "root_epoch": "2026-12", "root_fp": "f8374788dde0036a", "scope": "tanzuji/*",
 "scoped_pub": "5464f7f7c667523025e291f6637ba24ca95c8daa0960e2cca8a23ca2d3db2eaf",
 "seq_alloc": [1, 10000], "serial": "tanzuji-2026-12-23-01", "sig": "4ba4618bc71192210ce7665fe2e614c4a9be8a7dace07f04f98b18d2076fa34b9ca07e384f344d15c53ed280522d87590a9d09f02e37ccb3d93199c4ec449f08",
 "v": 2, "valid_from": "2026-12-23T00:00:00Z", "valid_until": "2027-06-21T00:00:00Z"
}
CRED_LEGACY = {
 "kind": "organ-authorization-credential", "role": "forge",
 "root_epoch": "2026-12", "root_fp": "f8374788dde0036a", "scope": "meter/*",
 "scoped_pub": "5464f7f7c667523025e291f6637ba24ca95c8daa0960e2cca8a23ca2d3db2eaf",
 "serial": "meter-2026-12-21-01",
 "sig": "f26d010e24ad0fb218ad9b11bc9cd1c7617333b6b1d4bc981a94d27c3274b33416e8c0535d875c617a67419fccd7f266a3d35e98e5c913cbcb671665cd6fb80c",
 "v": 1, "valid_from": "2026-12-21T00:00:00Z", "valid_until": "2027-06-21T00:00:00Z", "legacy": True
}
DEMO = {
    "address": "iqa://b4d51e682f9da24d2084101b43ecd65d.forge.iqa",
    "breakdown": "{\"交通\":6.2}", "calculated_at": "2026-12-21T06:02:26+08:00",
    "carbon_kg": 18.76, "cred_serial": "meter-2026-12-21-01",
    "kind": "meter-sealed-record", "nonce": "cde41589d393f729",
    "root_epoch": "2026-12", "scoped_fp": "e564d9c24b9f92a3",
    "sig": "5b5d5c72e33807539b0e2b5c460bf1564c5dfcd0f001c783da1e5465d0ae0cc38f83ae3563594b2adb2996f4d97d6be4941b41bceaa0d9f399dc7bc65e06f003",
    "subject": "meter/carbon/meter-20261221060226-51578e4d",
}

def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')

def check(cond, label):
    print(('PASS  ' if cond else 'FAIL  ') + label)
    return bool(cond)

def verify_v3(record, CRED):
    results = []
    scoped_pub = bytes.fromhex(CRED['scoped_pub'])
    cred_body = {k: v for k, v in CRED.items() if k not in ('sig', 'legacy')}
    results.append(check(E.verify(ROOT_PUB, canonical(cred_body), bytes.fromhex(CRED['sig'])),
                         'IQA Organ Stamp (delegated): root key signature on v:3 credential'))
    iu = record.get('intent_uri', '')
    tmpl = CRED.get('intent_template', '')
    rest = iu[7:].split('.', 1)[1] if iu.startswith('rttp://') and '.' in iu[7:] else ''
    results.append(check(iu.startswith('rttp://') and '/' not in iu[7:] and tmpl == 'rttp://*.' + rest,
                         'intent_uri matches root-signed intent_template'))
    intent = iu[7:].split('.', 1)[0]
    results.append(check(intent in ('guest', 'registered') and intent == record.get('client_tier'),
                         'client_tier bound in intent_uri'))
    rs = hashlib.sha256(iu[7:].split('/', 1)[0].encode('ascii')).hexdigest()[:32]
    results.append(check(rs == record.get('route_shard'), 'route_shard re-derived from intent authority (§4.4)'))
    results.append(check(record.get('address') == 'iqa://' + rs + '.forge.iqa',
                         '§7 pairing: iqa subject is the same 16-octet ROUTE_SHARD'))
    body = {k: v for k, v in record.items() if k not in ('sig', 'address', 'canonical_digest')}
    results.append(check(hashlib.sha256(canonical(body)).hexdigest() == record.get('canonical_digest'),
                         'canonical_digest (64 hex) matches signed bytes'))
    rsig = {k: v for k, v in record.items() if k not in ('sig', 'address')}
    results.append(check(E.verify(scoped_pub, canonical(rsig), bytes.fromhex(record['sig'])),
                         'scoped key signature on sealed record'))
    sa = CRED.get('seq_alloc')
    ss = record.get('seal_seq')
    results.append(check(isinstance(sa, list) and isinstance(ss, int) and sa[0] <= ss <= sa[1],
                         'seal_seq within root-signed seq_alloc ' + str(sa)))
    results.append(check(E.fingerprint(scoped_pub) == record.get('scoped_fp'),
                         'scoped_fp in record matches credential'))
    results.append(check(record.get('cred_serial') == CRED['serial'] and record.get('root_epoch') == CRED['root_epoch'],
                         'credential serial and root epoch bound in record'))
    results.append(check(str(record.get('subject', '')).startswith(CRED['scope'][:-1]),
                         'subject within declared scope ' + CRED['scope']))
    return all(results)

def verify_legacy(record, CRED):
    results = []
    scoped_pub = bytes.fromhex(CRED['scoped_pub'])
    cred_body = {k: v for k, v in CRED.items() if k not in ('sig', 'legacy')}
    results.append(check(E.verify(ROOT_PUB, canonical(cred_body), bytes.fromhex(CRED['sig'])),
                         'IQA Organ Stamp (delegated): root key signature on Organ Authorization credential'))
    results.append(check(CRED['root_fp'] == E.fingerprint(ROOT_PUB), 'credential root_fp matches root public key'))
    seq_alloc = CRED.get('seq_alloc'); seal_seq = record.get('seal_seq')
    if seal_seq is not None:
        results.append(check(isinstance(seq_alloc, list) and len(seq_alloc) == 2 and
                             isinstance(seal_seq, int) and seq_alloc[0] <= seal_seq <= seq_alloc[1],
                             'seal_seq within root-signed seq_alloc ' + str(seq_alloc)))
    else:
        results.append(check(CRED.get('legacy') is True, 'legacy receipt accepted without seal_seq'))
    results.append(check(E.fingerprint(scoped_pub) == CRED['scoped_pub'][:16] or
                         E.fingerprint(scoped_pub) == record.get('scoped_fp'),
                         'credential binds the scoped key used here'))
    body = {k: v for k, v in record.items() if k not in ('sig', 'address')}
    results.append(check(E.verify(scoped_pub, canonical(body), bytes.fromhex(record['sig'])),
                         'scoped key signature on sealed record'))
    results.append(check(record.get('scoped_fp') == E.fingerprint(scoped_pub), 'scoped_fp in record matches credential'))
    results.append(check(record.get('cred_serial') == CRED['serial'], 'credential serial bound in record'))
    results.append(check(record.get('root_epoch') == CRED['root_epoch'], 'root epoch bound in record'))
    results.append(check(str(record.get('subject', '')).startswith(CRED['scope'][:-1]),
                         'subject within declared scope ' + CRED['scope']))
    addr = 'iqa://' + hashlib.sha256(canonical(body)).hexdigest()[:32] + '.forge.iqa'
    results.append(check(addr == record.get('address'), 'iqa address re-derived from sealed bytes'))
    return all(results)

def verify(record):
    serial = record.get('cred_serial')
    if serial == CRED_V3['serial']:
        ok = verify_v3(record, CRED_V3)
    elif serial == CRED_V2['serial']:
        ok = verify_legacy(record, CRED_V2)
    elif serial == CRED_LEGACY['serial']:
        ok = verify_legacy(record, CRED_LEGACY)
    else:
        ok = check(False, 'credential serial recognised')
    print('\nRESULT: ' + ('VERIFIED' if ok else 'NOT VERIFIED'))
    return ok

if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] == '--demo':
        print('Verifying bundled real example receipt:\n')
        sys.exit(0 if verify(DEMO) else 1)
    elif len(sys.argv) == 2:
        rec = json.load(open(sys.argv[1], encoding='utf-8'))
        if 'record' in rec:
            rec = rec['record']
        sys.exit(0 if verify(rec) else 1)
    else:
        print(__doc__)
