# TritCoin core 0.1.0 — experimental, not a currency launch

A standalone C++17 UTXO transition engine inspired by early Bitcoin, preserving the historical reproduction untouched. No mainnet, wallet, mining, P2P, real-fund use, or consensus deployment. Research API, not frozen.

## Build
Requires OpenSSL 3.5+ with default provider ML-DSA-65 and CMake 3.20+.
```sh
cmake -S core -B build/tritcore
cmake --build build/tritcore
ctest --test-dir build/tritcore --output-on-failure
```

## Consensus candidate wire profile TC-UTXO-1
All fixed-width integers little-endian except amount. No native struct serialization. Body = version u8=1, chain ID 32 bytes, input count u16 (1..64), each previous txid 32 bytes + index u32, output count u16 (1..64), each output amount 9 bytes followed by opcode u8 and payload. CHECKPQ=1: 32-byte key ID. CHECKHEIGHT_PQ=2: key ID and positive absolute height u32. RETURN=0x6a: u8 length and 0..80 raw bytes, value zero. No trailing bytes. Witness appended in input order, exactly 1952 public key bytes and 3309 signature bytes each. Bounds are TritCoin design choices, not current Bitcoin relay rules.

Amount = unsigned integer atomic units, 14 fixed base27 digits MSB-first, digit d maps to balanced trits (d/9-1,d%9/3-1,d%3-1). Use CDCABI T5 packing (digit=t+1, MSB-first, final 3 zero digits). Reject bytes 243..255, nonzero padding, overflow. 21 million * 10^8 is a provisional monetary range, not a supply issuance rule. Other fields and crypto remain octets. Base27 is encoding, not cryptography or automatic speedup.

Hash = SHA256(ASCII domain || 00 || bytes). Domains TRITCOIN/KEY/1 (raw public key), TRITCOIN/TXID/1 (body), TRITCOIN/WTXID/1 (full wire). Each signature is pure ML-DSA-65 over ASCII TRITCOIN/SPEND/1 || 00 || body || input index u32 || serialized previous output, empty ML-DSA context. All outputs, chain, and input references signed; no alternate sighash or classical fallback. Never truncate or re-encode standardized keys/signatures. Block witness commitment required before consensus deployment.

UTXO input must exist, be unique, unlocked at supplied height and satisfy its key commitment and signature. Sum inputs and outputs checked independently within monetary range; fee = input - output. RETURN is provably unspendable and never inserted into UTXO state. All validation precedes copy/swap state change. Single writer; snapshot is trusted, no mint path. Copy/swap reference is intentionally not scalable. Only fixed contract templates, no loops, arbitrary script, contract storage or gas.

## Provenance and boundaries
- CDCABI candidate pinned reference: https://github.com/xulytiengviet/CDCABI/tree/443f33981627ffd95cd4675f78af923c38a363af ; spec/ABI.md B27 and T5 mapping implemented independently, no CDCABI source copied or linked; no ABI conformance claim until cross-project tests.
- CVNSS4.0 converter v5.0.0-audit-safe (user supplied SHA256 8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708) is many-to-one. Do not normalize signed bytes or addresses with it. Optional off-chain UI only; not redistributed.
- https://bitcoin.org/bitcoin.pdf ; https://csrc.nist.gov/pubs/fips/204/final ; https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/
- OP_RETURN-inspired data template, not byte-compatible Bitcoin Script; 80 bytes is our cap. Keep personal data off-chain; commit a digest instead.
- SHA256 and ML-DSA address different threats; no claim of quantum-proof PoW or independently audited security.
- Required next gates: authenticated genesis/chain ID, coinbase supply and maturity, PoW retarget and most-work/reorg, block and witness commitments, persistent atomic UTXO/undo, network DoS and size limits, FIPS known-answer vectors and fuzzing, CDCABI differential test, independent review. No real assets until all gates pass.

## Optional CDCABI differential conformance
Supply your authorized RC3 C library and headers, preferably from the pinned revision above. The production candidate wire codec has no runtime CDCABI dependency; this optional executable tests parity of all 27 symbols and 100002 amount vectors against the actual C ABI.
```sh
cmake -S core -B build/parity -DTRITCOIN_CDC_PARITY=ON -DCDCABI_INCLUDE_DIR=/path/to/include -DCDCABI_LIBRARY=/path/to/libcdcabi.a
cmake --build build/parity
ctest --test-dir build/parity --output-on-failure
```
Not run by default; no conformance claim until the optional target is executed. Do not distribute external artifacts without permission.
