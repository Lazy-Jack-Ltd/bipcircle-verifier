# Verifier protocol rules

What this verifier requires of an attestation, and which verdict each failure gives. The producer side of the
protocol (memo layout, witness format, seal canonical form) is described in BIPCircle's
`Documentation/architecture/public-reserve-verifier-protocol.md`; this file is the verifier's half and wins for
anything the verifier decides.

Verdicts: **FAIL** means the evidence contradicts the claim. **INCONCLUSIVE** means a required check could not be
performed or bound, so nothing is claimed. **PASS** only when every check ran and none failed. Any failure gives
FAIL; otherwise any inconclusive entry gives INCONCLUSIVE.

Time windows and limits are in `src/config/verifierPolicy.json` (closed schema, checked at load).

## Anchor transaction (Memo 1 and Memo 5)

| Rule | Code | Verdict |
|---|---|---|
| Signed by the tenant's pinned publishing account | `XRPL_ACCOUNT_MISMATCH` | FAIL |
| In a validated ledger (`validated: true`) | `XRPL_TX_NOT_VALIDATED` | INCONCLUSIVE, stop |
| The transaction asked for (hash equal, hex case ignored) | `XRPL_TX_HASH_MISMATCH` | FAIL |
| Succeeded (`meta.TransactionResult` is `tesSUCCESS`) | `XRPL_TX_NOT_SUCCESS` | FAIL |
| Carries a ledger close time (`date`) | `ANCHOR_CLOSE_TIME_MISSING` | INCONCLUSIVE |

The close time (`date`, seconds since 2000-01-01 UTC) and the `ledger_index` are the only times and heights the
producer does not choose. Every other time is judged against them.

## Witness and seals

| Rule | Code | Verdict |
|---|---|---|
| Witness `asOfDate` (start of that UTC day) at or before the close time and at most `anchorFreshness.maxAsOfDistanceHours` (48) before it | `ANCHOR_ASOF_OUT_OF_WINDOW` | INCONCLUSIVE |
| Witness `tenantId` is the pinned `bipcircleTenantId` | `WITNESS_TENANT_MISMATCH` | FAIL |
| Every seal's **signed** `tenantId` is the pinned `bipcircleTenantId` | `SEAL_TENANT_MISMATCH` | FAIL |
| Each summed balance seal's **signed** time (`asOf`, else `signedAt`, inside the canonical bytes) within `sealFreshness.maxSealAgeHours` (48) of `asOfDate` | `POR-SEAL-FRESHNESS-01` | FAIL |
| Balance seals name `sealFreshness.balanceEndpoint` (`/v1/balance`) as their **signed** `endpoint`; a seal that names no endpoint is refused too | `POR-SEAL-FRESHNESS-01` | FAIL |
| Each summed balance seal's **signed** time within the one reserve window of the anchor close time (below) | `RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW` | INCONCLUSIVE |

The envelope `signedAt` of a seal is not signed and is never read. Of several reads of one account, the one with the
latest signed time counts.

### One window between the reserve and the supply

The supply is read at the anchor close (next section). Every summed balance seal's signed time `t` must satisfy

    close - reserveAtAnchor.maxSealBeforeCloseHours (24 h)  <=  t  <=  close + reserveAtAnchor.maxSealAfterCloseSeconds (120 s)

so no reserve figure is more than one configured window away from the supply it is compared with. The 120 seconds
after the close only cover XRPL close time rounding (rippled `close_time_resolution` is at most 120 s): the witness is
hashed into the anchor, so an honest seal is never signed after the anchor closed. The 48 hour rules above still apply
as well; they no longer bound the reserve against the supply on their own (before 0.8.2 the two together allowed about
96 hours). An anchor with no close time refuses every seal.

## Reserve

Only balance seals from an account pinned in `src/tenants.json` `reserveAccounts` are summed. A pin is
`{ currency, provider, bankAccountId }`; `bankAccountId: null` means the provider's one account whose seals carry no
account reference (`bankAccountId`, `accountId` or `connectionId` in the signed payload). Seals from other accounts
are counted as `unpinnedSealCount` and left out. `sumBankReserves` called directly without `reserveAccounts` or
`anchorCloseTimeMs` returns a figure, not a verdict: only `verify()` applies every rule here.

| Rule | Code | Verdict |
|---|---|---|
| The tenant pins at least one reserve account for the cell's currency | `RESERVE_ACCOUNTS_UNPINNED` | INCONCLUSIVE |
| The cell has at least one balance seal from a pinned account | `NO_RESERVE_EVIDENCE[<cell>]` | INCONCLUSIVE |
| Reserve at or above supply (less the cell's strictest declared tolerance) | `RESERVE_SHORTFALL[<cell>]` | FAIL |

A cell with no reserve evidence and a supply above zero is both: FAIL on the shortfall, with the missing evidence
named. A sealed balance of zero against a supply of zero is PASS, because the evidence exists.

## Supply at the anchor

| Chain | Read | At |
|---|---|---|
| XRPL issued currency | `gateway_balances` obligations of the token issuer | `ledger_index` of the anchor transaction |
| ERC-20 | `eth_call totalSupply()` | the last block whose timestamp is at or before the anchor close time |

XRPL's `gateway_balances` omits `obligations` when the issuer has issued nothing ("Omitted if empty", XRPL
reference for `gateway_balances`), and omits a currency it has not issued. The verifier reads exactly that as a
supply of 0, and nothing else: the answer must name the issuer asked about (`account`), `obligations` when present
must be a currency map, and the currency's amount when present must be a string. Any other shape is
`SUPPLY_HEIGHT_UNAVAILABLE` (INCONCLUSIVE), never 0. The XRPL supply is only as good as the node that answers: pick a
node you trust with `--rpc-url`, as for every other ledger read.

The Ethereum block is found by a bracketed search (`eth_getBlockByNumber`), never guessed: block `b` with
`time(b) <= close < time(b + 1)`, at most `ethBlockSearch.maxSteps` reads. Every block answer must carry the number
asked for; an XRPL answer must name the ledger asked for and be validated.

| Rule | Code | Verdict |
|---|---|---|
| The node can answer at that height (history kept, state not pruned) | `SUPPLY_HEIGHT_UNAVAILABLE` | INCONCLUSIVE |
| An Ethereum endpoint was given for an EVM token | `ETH_RPC_URL_NOT_SUPPLIED` | INCONCLUSIVE |

A recent anchor can usually be read on a public endpoint; an older one needs a full history XRPL node and an
archive Ethereum node.

## What the producer must provide

- Anchor each witness close to its date: at or after the start of `asOfDate` (UTC) and within 48 hours of it.
- Seal every reserve account at most 24 hours before the anchor closes, and never after it.
- Sign `tenantId` into every seal (the canonical form already requires it) and anchor only seals of that tenant.
- Sign `asOf` (or `signedAt`) and `endpoint` into every balance seal.
- Seal the reserve accounts the verifier pins, and sign `bankAccountId` into balance seals when a provider holds
  more than one account, so each reserve account can be pinned by id.
