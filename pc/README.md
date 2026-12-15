# TritCoin PC Testnet 0.1.0 (local laboratory)
Windows 10/11 x64, native Win32 C++17, existing TC-UTXO-1, ML-DSA-65. Not .NET WinForms; WinForms-style native UI. No public network, no peer discovery, no mining, no real value. Two wallets automatically created, additional wallets possible. One private ledger per Windows profile, no transfers across PCs. A single genesis UTXO of 21,000,000 TTC belongs to the local faucet; no mint after creation, zero fees. 100 TTC per request until exhausted. Testnet chain ID derived from a fresh faucet key. All transfers signed/verified by core, journal replay checks full supply. Each atomic unit is 1e-8 TTC. File wallet.dat stored in LocalAppData/TritCoinPC, protected by Windows user DPAPI; single writer, write-through replace. Not a production wallet; no backup/recovery across Windows profiles, malware protection, independent audit or code signing.
 
Address: literal CVNSS then 55 uppercase base26 characters encoding full 256-bit public-key commitment then 7 uppercase base26 characters encoding 32-bit checksum (domain TRITCOIN/PC-ADDR/1). Only A-Z, fixed 67 characters, no digits, no punctuation, case-sensitive. Cryptographically random key, deterministic address. Base26 presentation is distinct from Base27/T5 consensus amount serialization; no CVNSS converter normalization.

## Test
```sh
cmake -S pc -B build/pc
cmake --build build/pc
ctest --test-dir build/pc --output-on-failure
```
OpenSSL 3.5+ ML-DSA provider. Windows build includes native GUI and --self-test for DPAPI round trip. The bundled testnet.html creates a local request file only; import it in the selected wallet. Send 12.5 from wallet 1 to wallet 2, then 2.5 back; after a 100 grant balances 90 and 10. No simulated success: core apply must pass before journal is saved. Installation is per user and uninstall preserves wallet data.
