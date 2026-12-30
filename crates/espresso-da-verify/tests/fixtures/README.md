# Espresso fixtures

Unmodified responses from the public Espresso query services, fetched with plain HTTP
GETs. Mainnet headers are v0.6, decaf headers v0.7.

## Mainnet

From `https://query.main.net.espresso.network/v1`:

| File | Endpoint |
|------|----------|
| `availability_header_37992819.json` | `/availability/header/37992819` |
| `light-client_header_37992819_37992818.json` | `/light-client/header/37992819/37992818` |
| `light-client_namespace_37992818_33139.json` | `/light-client/namespace/37992818/33139` |
| `availability_header_38050417.json` | `/availability/header/38050417` |
| `light-client_namespace_38050417_33139.json` | `/light-client/namespace/38050417/33139` |

- The block Merkle tree root of header 37992819 binds the mainnet light-client
  `blockCommRoot` 9166313869103883535925706493264681099023153126450771453735229929228955208609
  emitted for Espresso height 37992819.
- The header proof shows header 37992818 is a leaf under the root of header 37992819.
- Namespace 33139 of header 37992818 holds 2 transactions (2189 and 865 bytes). Block
  37992818 was picked from the namespace tables returned by
  `/availability/header/37992719/37992819`.
- Namespace 33139 of header 38050417 holds 3 transactions.

## Decaf testnet

From `https://query.decaf.testnet.espresso.network/v1`:

| File | Endpoint |
|------|----------|
| `availability_header_27953760.json` | `/availability/header/27953760` |
| `light-client_header_27953760_27953759.json` | `/light-client/header/27953760/27953759` |
| `light-client_namespace_27953759_3313939.json` | `/light-client/namespace/27953759/3313939` |

- The header proof shows header 27953759 is a leaf under the root of header 27953760.
- Namespace 3313939 of header 27953759 holds 1 transaction (861 bytes).
