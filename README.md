# Redact

A trade secret protection layer built on the Stacks blockchain. Redact enables organizations to register confidential business information with on-chain access control, tamper-proof audit trails, and automated breach detection — without ever exposing sensitive content on-chain.

---

## Overview

Redact stores a SHA-256 hash of your confidential payload on-chain while the actual content remains off-chain in your secure storage of choice. The contract enforces who can access each secret, tracks every access attempt in an immutable audit log, and automatically locks secrets when unauthorized access attempts exceed a configurable threshold.

---

## Features

- **Classification levels** — Assign CONFIDENTIAL, SECRET, or TOP-SECRET classification to each registered secret.
- **Content-hash anchoring** — Only a SHA-256 hash of the secret payload is stored on-chain, keeping sensitive data off the public ledger while preserving integrity.
- **Granular access grants** — Issue time-limited or permanent access grants to specific principals, with optional re-delegation rights.
- **Immutable audit log** — Every action (registration, access, grant, revocation, breach report) is written to an append-only on-chain log.
- **Automated breach detection** — Unauthorized access attempts increment a per-secret breach counter. After five failed attempts the secret is automatically locked.
- **Breach reporting** — Owners, admins, and active grantees can file formal breach reports with a description and an optional suspect principal.
- **Admin management** — The contract owner can designate additional admins who have global management rights across all secrets.
- **Ownership transfer** — Secrets can be transferred to a new owner at any time, provided the secret is not revoked.
- **Permanent revocation** — Secrets can be irreversibly revoked to signal end-of-life or confirmed compromise.

---

## Contract Architecture

### Classification Constants

| Constant | Value | Label |
|---|---|---|
| `CLASSIFICATION-CONFIDENTIAL` | `u1` | CONFIDENTIAL |
| `CLASSIFICATION-SECRET` | `u2` | SECRET |
| `CLASSIFICATION-TOP-SECRET` | `u3` | TOP-SECRET |

### System Constants

| Constant | Value | Description |
|---|---|---|
| `BREACH-THRESHOLD` | `u5` | Unauthorized attempts before auto-lockdown |
| `MAX-GRANTS` | `u50` | Maximum access grants per secret |
| `MAX-GRANT-TTL` | `u52560` | Maximum grant duration in blocks (~1 year) |

---

## Contract Functions

### Admin Management

#### `add-admin`
```
(add-admin (new-admin principal)) -> (response bool uint)
```
Adds a new admin to the contract. Only the contract owner or an existing admin may call this function.

| Parameter | Type | Description |
|---|---|---|
| `new-admin` | `principal` | The address to be granted admin privileges |

---

#### `remove-admin`
```
(remove-admin (target-admin principal)) -> (response bool uint)
```
Removes an existing admin. Only the contract owner may call this function.

| Parameter | Type | Description |
|---|---|---|
| `target-admin` | `principal` | The admin address to be removed |

---

### Secret Management

#### `register-secret`
```
(register-secret (label (string-ascii 64)) (classification uint) (content-hash (buff 32))) -> (response uint uint)
```
Registers a new trade secret. Returns the assigned `secret-id` on success.

| Parameter | Type | Description |
|---|---|---|
| `label` | `(string-ascii 64)` | Human-readable identifier for the secret |
| `classification` | `uint` | Classification level: `u1`, `u2`, or `u3` |
| `content-hash` | `(buff 32)` | SHA-256 hash of the off-chain secret payload |

---

#### `update-secret-hash`
```
(update-secret-hash (secret-id uint) (content-hash (buff 32))) -> (response bool uint)
```
Updates the stored content hash to reflect a new version of the payload. Callable by the secret owner or an admin. The secret must not be revoked or breach-locked.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret to update |
| `content-hash` | `(buff 32)` | SHA-256 hash of the new off-chain payload |

---

#### `reclassify-secret`
```
(reclassify-secret (secret-id uint) (classification uint)) -> (response bool uint)
```
Changes the classification level of an existing secret. Callable by the secret owner or an admin.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret to reclassify |
| `classification` | `uint` | New classification level: `u1`, `u2`, or `u3` |

---

#### `revoke-secret`
```
(revoke-secret (secret-id uint)) -> (response bool uint)
```
Permanently revokes a secret. This action is irreversible. Callable by the secret owner or an admin.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret to revoke |

---

#### `transfer-ownership`
```
(transfer-ownership (secret-id uint) (new-owner principal)) -> (response bool uint)
```
Transfers ownership of a secret to a new principal. Only the current owner may call this function.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret to transfer |
| `new-owner` | `principal` | The principal that will become the new owner |

---

### Access Grant Management

#### `grant-access`
```
(grant-access (secret-id uint) (grantee principal) (expires-at uint) (can-redelegate bool)) -> (response bool uint)
```
Grants a principal access to a specific secret. Callable by the owner, an admin, or an active grantee with re-delegation rights. Pass `u0` for `expires-at` to create a non-expiring grant.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret |
| `grantee` | `principal` | The principal receiving access |
| `expires-at` | `uint` | Block height at which the grant expires; `u0` for no expiry |
| `can-redelegate` | `bool` | Whether the grantee can delegate access to others |

---

#### `revoke-access`
```
(revoke-access (secret-id uint) (grantee principal)) -> (response bool uint)
```
Revokes an existing grant from a specific grantee. Callable by the secret owner or an admin.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret |
| `grantee` | `principal` | The principal whose access is being revoked |

---

#### `surrender-access`
```
(surrender-access (secret-id uint)) -> (response bool uint)
```
Allows a grantee to voluntarily relinquish their own access to a secret.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret to surrender access for |

---

### Access Verification

#### `access-secret`
```
(access-secret (secret-id uint)) -> (response {label, classification, content-hash, owner, updated-at} uint)
```
Attempts to access a secret. If authorized, records a successful access event in the audit log and returns the secret metadata. If unauthorized, increments the breach counter and returns `ERR-ACCESS-DENIED`. If the breach counter reaches the threshold, the secret is automatically locked.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the secret to access |

**Returns (on success):**

| Field | Type | Description |
|---|---|---|
| `label` | `(string-ascii 64)` | The secret's label |
| `classification` | `uint` | The classification level |
| `content-hash` | `(buff 32)` | SHA-256 hash of the off-chain payload |
| `owner` | `principal` | Current owner of the secret |
| `updated-at` | `uint` | Block height of the last update |

---

### Breach Management

#### `report-breach`
```
(report-breach (secret-id uint) (suspect (optional principal)) (description (string-ascii 256))) -> (response uint uint)
```
Files a formal breach report for a secret. Also increments the breach counter. Callable by the owner, an admin, or any active grantee. Returns the assigned `report-id`.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the compromised secret |
| `suspect` | `(optional principal)` | The suspected bad actor, if known |
| `description` | `(string-ascii 256)` | A description of the suspected breach |

---

#### `unlock-secret`
```
(unlock-secret (secret-id uint)) -> (response bool uint)
```
Unlocks a breach-locked secret after manual review. Resets the breach counter to zero. Callable by the secret owner or an admin.

| Parameter | Type | Description |
|---|---|---|
| `secret-id` | `uint` | The identifier of the locked secret |

---

### Read-Only Views

#### `get-secret-meta`
```
(get-secret-meta (secret-id uint)) -> (optional {...})
```
Returns the full metadata record for a secret, including owner, label, classification, content hash, timestamps, revocation status, breach count, breach lock status, and grant count.

---

#### `get-grant`
```
(get-grant (secret-id uint) (grantee principal)) -> (optional {...})
```
Returns the grant record for a specific grantee on a specific secret, including who granted it, when it was granted, its expiry, and whether re-delegation is permitted.

---

#### `check-access`
```
(check-access (secret-id uint) (accessor principal)) -> bool
```
Returns `true` if the given principal currently has valid access to the secret. Does not write to the audit log.

---

#### `get-audit-entry`
```
(get-audit-entry (entry-id uint)) -> (optional {...})
```
Returns a single audit log entry by its ID, including the secret ID, actor, action, optional target, block height, success flag, and note.

---

#### `get-breach-report`
```
(get-breach-report (report-id uint)) -> (optional {...})
```
Returns a single breach report by its ID.

---

#### `get-audit-count`
```
(get-audit-count) -> uint
```
Returns the total number of audit log entries written.

---

#### `get-secret-count`
```
(get-secret-count) -> uint
```
Returns the total number of secrets ever registered.

---

#### `get-breach-report-count`
```
(get-breach-report-count) -> uint
```
Returns the total number of breach reports filed.

---

#### `get-owner-secret-count`
```
(get-owner-secret-count (owner principal)) -> {count: uint}
```
Returns the number of secrets registered by a given owner.

---

#### `is-contract-admin`
```
(is-contract-admin (addr principal)) -> bool
```
Returns `true` if the given address is the contract owner or a designated admin.

---

#### `grant-is-active`
```
(grant-is-active (secret-id uint) (grantee principal)) -> bool
```
Returns `true` if the given grantee has an active, non-expired grant on the secret.

---

## Error Codes

| Code | Constant | Description |
|---|---|---|
| `u1000` | `ERR-NOT-AUTHORIZED` | Caller lacks permission for this action |
| `u1001` | `ERR-SECRET-NOT-FOUND` | No secret exists with the given ID |
| `u1002` | `ERR-ALREADY-EXISTS` | Resource already exists |
| `u1003` | `ERR-INVALID-CLASSIFICATION` | Classification level is not 1, 2, or 3 |
| `u1004` | `ERR-ACCESS-DENIED` | Caller does not have access to this secret |
| `u1005` | `ERR-SECRET-REVOKED` | Secret has been permanently revoked |
| `u1006` | `ERR-GRANT-NOT-FOUND` | No grant found for the given grantee |
| `u1007` | `ERR-GRANT-EXPIRED` | The grant has passed its expiry block height |
| `u1008` | `ERR-SELF-GRANT` | Cannot grant access to yourself |
| `u1009` | `ERR-BREACH-LOCKED` | Secret is locked due to breach activity |
| `u1010` | `ERR-INVALID-TTL` | Expiry must be in the future and within MAX-GRANT-TTL |
| `u1011` | `ERR-MAX-GRANTS-REACHED` | Secret has reached the 50-grant limit |
| `u1012` | `ERR-INVALID-LABEL` | Label must be a non-empty string |
| `u1013` | `ERR-NOT-OWNER` | Caller is not the owner of this secret |
| `u1014` | `ERR-NOT-FOUND` | Generic not-found error |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.0 or later
- [Node.js](https://nodejs.org/) v18 or later (optional, for testing scripts)
- [Git](https://git-scm.com/)

### Install Clarinet

**macOS (Homebrew):**
```bash
brew install clarinet
```

**Linux / Windows (via cargo):**
```bash
cargo install clarinet
```

**Verify installation:**
```bash
clarinet --version
```

---

## Project Setup

Clone the repository and navigate into the project directory:

```bash
git clone <repository-url>
cd redact
```

Initialize a new Clarinet project (if starting from scratch):

```bash
clarinet new redact
cd redact
```

Place the contract file at `contracts/redact.clar`, then register it in `Clarinet.toml`:

```toml
[contracts.redact]
path = "contracts/redact.clar"
```

---

## Running Tests

### Console (REPL)

Launch an interactive Clarinet console to call functions manually:

```bash
clarinet console
```

Example session:

```clarity
;; Register a secret
(contract-call? .redact register-secret "Q4-pricing-model" u2 0x<sha256-hash>)

;; Grant access with expiry in 1000 blocks
(contract-call? .redact grant-access u1 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM u1500 false)

;; Attempt to access the secret
(contract-call? .redact access-secret u1)

;; View the audit log
(contract-call? .redact get-audit-entry u1)
```

### Automated Tests

Run the full test suite:

```bash
clarinet test
```

Run a specific test file:

```bash
clarinet test tests/redact_test.ts
```

Check contract syntax and run static analysis:

```bash
clarinet check
```

---

## Deployment

### Testnet Deployment

1. Configure your testnet deployer wallet in `settings/Testnet.toml`:

```toml
[accounts.deployer]
mnemonic = "your twenty four word mnemonic phrase here"
```

2. Fund the deployer address with testnet STX via the [Stacks Testnet Faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).

3. Deploy to testnet:

```bash
clarinet deployments apply --devnet
```

Or generate and broadcast a deployment plan manually:

```bash
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

4. Confirm deployment on the [Stacks Testnet Explorer](https://explorer.hiro.so/?chain=testnet).

### Mainnet Deployment

1. Configure your mainnet deployer wallet in `settings/Mainnet.toml`.

2. Generate the mainnet deployment plan:

```bash
clarinet deployments generate --mainnet
```

3. Review the generated plan in `deployments/` before applying.

4. Apply the deployment:

```bash
clarinet deployments apply --mainnet
```

5. Confirm the contract on the [Stacks Mainnet Explorer](https://explorer.hiro.so/).

---

## Security Considerations

- **Off-chain storage** — Redact anchors content hashes on-chain but does not store raw secrets. Ensure your off-chain storage is secured independently (e.g., encrypted at rest, access-controlled).
- **Hash integrity** — The `content-hash` field is a SHA-256 digest of the secret payload. Any change to the payload must be followed by an `update-secret-hash` call to keep the on-chain record current.
- **Grant expiry** — Grant expiry is enforced by Stacks block height, not wall-clock time. Block times are approximately 10 minutes on average but can vary.
- **Permanent revocation** — The `revoke-secret` function is irreversible. Revoked secrets cannot be reinstated.
- **Breach lockdown** — After five unauthorized access attempts the secret is automatically locked. Only the owner or an admin can unlock it via `unlock-secret`. Plan for an incident-response procedure before deploying to production.
- **Admin trust** — Admins have broad privileges across all secrets. Limit the admin set to trusted addresses and use multi-sig wallets where possible.
- **Re-delegation** — Granting `can-redelegate: true` allows a grantee to issue further grants. Use this capability sparingly.

---

## License

This project is licensed under the MIT License. See `LICENSE` for details.