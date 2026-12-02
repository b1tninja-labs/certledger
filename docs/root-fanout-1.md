# Root-list fan-out

`certledger/rootlists.py` turns captured get-roots lists into an operator matrix.
The loopback reader draws that matrix at `GET /cas`. This note says what each
section counts, and what the capture taken at 2026-11-17 23:10:59 UTC
(3:10 PM Pacific) contained.

A list here is one log's get-roots response. RFC 6962 is obsolete experimental,
superseded by RFC 9162, which is also experimental and current. The deployed
call is still RFC 6962 §4.7: `GET /ct/v1/get-roots` returns `certificates`, an
array of base64-encoded roots the log says it accepts, and that section defines
no signature field. RFC 9162 §5.7, the successor `get-anchors`, says the data
is not signed and the protocol depends on TLS for correctness. A completed
fetch is not authenticity. Two operators including one certificate are two
unsigned claims. `may_claim_absent` stays false. The page does not say a
certificate is missing from a log.

An operator is the operator entry in Chrome's log list. Two logs of one
operator are one operator.

The capture behind the numbers below is 132 lists that returned a certificate
set, 11 operators, and 1,535 distinct certificates.

## What the page counts

Inside one operator, "on every list" means each of that operator's captured
lists includes the certificate. "On some lists" means more than one list and
not every list. "On one list" means the operator has more than one captured
list and exactly one of them includes it. "Only this operator" means every
other operator's captured lists leave it out. A set of at most twelve is
named. A longer set names the logs, and names the certificates when one log
pattern holds at most eight.

Across operators, a containment is an operator whose captured certificates are
included in another operator's lists. `direct` is the next operator out, so a
list that is included only because it was already included in an intermediate
list is not repeated. A difference of at most six certificates is named
(added to a copied list, a near-copy, or a handful each way). One side of
seven to thirteen certificates beside a longer list is named, and the longer
side stays a count. Pairs are ordered by the share of the smaller operator's
list. The table keeps a pair when the other operator includes at least nine
tenths of the smaller list.

"Where one operator's lists differ" names a difference of at most thirteen
certificates between two captured lists of one operator, and gathers the same
certificates once. "Included by two or three operators" names a set of at most
twelve certificates that exactly those operators include. A longer set names
the organizations (the first `O=` in the RFC 4514 subject) that appear most
often.

## Who includes whom

An arrow runs from the smaller captured set to an operator whose lists include
every certificate in it. The number is how many further certificates the
larger set has. Cloudflare (615), DigiCert (586), and TrustAsia (449) are not
on an arrow: no other operator's captured set includes theirs, and theirs does
not include another operator's whole set.

```mermaid
flowchart LR
  SHECA["SHECA 220"] -->|+6| GoDaddy["GoDaddy 226"]
  SHECA -->|+36| HARICA["HARICA 256"]
  GoDaddy -->|+90| Geomys["Geomys 316"]
  GoDaddy -->|+86| IPng["IPng Networks 312"]
  GoDaddy -->|+354| LE["Let's Encrypt 580"]
  GoDaddy -->|+875| Google["Google 1101"]
  GoDaddy -->|+876| Sectigo["Sectigo 1102"]
```

SHECA's 220 certificates are included in GoDaddy's lists, and GoDaddy has 6
further (ANCERT Certificados Notariales V2, ePKI Root Certification Authority
- G2, SecureSign Root CA12, SecureSign RootCA11, Staat der Nederlanden EV Root
CA, and the Chunghwa ePKI certificate that has no common name). The same 220
are included in HARICA's lists, and HARICA has 36 further.

## Inside one operator

A direct step is a larger list that includes a smaller list of the same
operator, with no captured list of that operator at a size in between. The
added count is the larger list's further certificates.

| Operator | Smaller lists | Certificates | Larger lists | Added |
|---|---|---:|---|---:|
| DigiCert | 2 sphinx2027 | 429 | 2 sphinx2026, wyvern2026h1 | 1 |
| GoDaddy | aquamarine2027h1, 2 aquamarine2028 | 220 | aquamarine2026, aquamarine2027h2 | 6 |
| IPng Networks | 2 gouda2028 | 220 | gouda2026, 2 gouda2027 | 18 |
| Geomys | loreto and navigli2028 | 88 | navigli 2026/2027 | 32 |
| IPng Networks | 2 rennet2028 | 76 | rennet 2026/2027 | 32 |
| Google | parcelyard and plumbersarms | 226 | 4 coachandhorses | 40 |
| Geomys | trastevere and tuscolo2028 | 221 | tuscolo 2026/2027 | 47 |
| Let's Encrypt | sycamore and willow 2028 | 221 | sycamore and willow 2026/2027 | 290 |

DigiCert's one extra certificate is the Chunghwa ePKI root, the same
certificate as in GoDaddy's six. Cloudflare, HARICA, and SHECA each publish
one certificate set. Sectigo and TrustAsia have no size-adjacent nesting.
Sectigo's Mammoth and Sabre lists are the one certificate Merge Delay Monitor
Root, and that certificate is included in the Elephant/Tiger set of 242 and
the Monument/Statue set of 232. Tigger's 136 certificates sit between those
sizes, which is why those steps are not in the table.

The closest pair that is not nested, by the sum of the two exclusive sides:

| Operator | Lists | One side | Other side | Shared |
|---|---|---:|---:|---:|
| IPng Networks | lipase2028 and rennet 2026/2027 | 8 | 5 | 103 |
| Let's Encrypt | twig 2026/2027 and sycamore/willow 2026/2027 | 69 | 18 | 493 |
| Sectigo | elephant/tiger and monument/statue | 20 | 10 | 222 |
| TrustAsia | the two 416-certificate sets | 33 | 33 | 383 |
| DigiCert | wyvern 2026h2/2027 and the 430-set | 156 | 39 | 391 |
| Geomys | the 221-set and the 120-set | 155 | 54 | 66 |

Google's parcelyard/plumbersarms set and Submariner share one certificate and
then differ by 225 and 12. That pair is the smallest exclusive sum Google has,
and the lists barely overlap.

Of the additions from 14 to 40 certificates, one side is a single organization.
HARICA's lists include 14 certificates that Sectigo's lists do not, and all 14
are Apple Inc. (Apple Platform roots and Apple Root certificates). Geomys's
addition of 32 and IPng Rennet's addition of 32 are the same 32 certificates,
and they are mixed. Google's addition of 40 is mixed. Let's Encrypt's
additions of 290 and 456 are mixed. Those stay counts.

## How many operators include a certificate

| Operators including it | Certificates |
|---:|---:|
| 1 | 626 |
| 2 | 169 |
| 3 | 134 |
| 4 | 148 |
| 5 | 47 |
| 6 | 154 |
| 7 | 12 |
| 8 | 18 |
| 9 | 7 |
| 10 | 65 |
| 11 | 155 |

The eleven counts sum to 1,535.

155 certificates are included by every operator. One subject contains the
whole word monitor: Merge Delay Monitor Root. The organizations named most
often are Google Trust Services LLC (8), DigiCert Inc (7), SSL Corporation (6),
GlobalSign (5), and QuoVadis Limited (5).

65 certificates are included by ten operators. 63 of them are included by
every operator except Cloudflare. The other two are one certificate each:
Baltimore CyberTrust Root, which DigiCert's lists do not include, and the
Chunghwa ePKI root, which SHECA's lists do not include.

Seven certificates are included by nine operators. Five are included by every
operator except GoDaddy and SHECA: D-TRUST Root CA 3 2013, DigiCert Assured ID
Root G2, GeoTrust Primary Certification Authority - G2, OISTE WISeKey Global
Root GA CA, and Starfield Services Root Certificate Authority - G2. Two are
included by every operator except HARICA and SHECA: ANCERT Certificados
Notariales V2 and ePKI Root Certification Authority - G2.

Twelve certificates are included by seven operators. Five of them, included by
every operator except Cloudflare, GoDaddy, HARICA, and SHECA, are the four
CommScope Public Trust roots and FIRMAPROFESIONAL CA ROOT-A WEB.

## Log state

The state string is the one on the captured log list. This capture uses six
strings: usable (39 logs), none (39), qualified (36), rejected (8), readonly
(6), pending (4). A cell is the union of certificates on that operator's logs
in that state. A certificate can sit in more than one cell of the same row
when logs of different states include it. Let's Encrypt's rejected union and
its usable union are the same 511 certificates. DigiCert's rejected union of
430 is the Sphinx 2026 / Wyvern 2026h1 set, which the usable Wyvern 2026h2 and
2027 lists do not include in full.

| Operator | Usable | Qualified | Pending | None | Rejected |
|---|---:|---:|---:|---:|---:|
| Cloudflare | 615 | 0 | 0 | 0 | 0 |
| DigiCert | 586 | 0 | 0 | 0 | 430 |
| Geomys | 268 | 221 | 0 | 120 | 0 |
| GoDaddy | 0 | 226 | 0 | 0 | 0 |
| Google | 226 | 0 | 0 | 1,101 | 0 |
| HARICA | 0 | 256 | 0 | 0 | 0 |
| IPng Networks | 267 | 267 | 0 | 275 | 0 |
| Let's Encrypt | 511 | 221 | 0 | 562 | 511 |
| Sectigo | 242 | 232 | 0 | 1,101 | 242 |
| SHECA | 0 | 0 | 220 | 0 | 0 |
| TrustAsia | 416 | 416 | 0 | 0 | 0 |

Geomys and Let's Encrypt each have a usable set that includes their qualified
set (47 and 290 further). GoDaddy and HARICA have qualified lists and no
usable list in this capture. SHECA's four lists are pending. 827 certificates
appear on a usable log of at least one operator. 708 appear on no usable log.
Of those 708, 587 are included by one operator.

Where a rejected list can be set beside a usable list of the same operator,
DigiCert, Let's Encrypt, and Sectigo's Elephant and Tiger rejected lists match
a usable set of that operator. Sectigo's Mammoth and Sabre rejected lists hold
only Merge Delay Monitor Root, which the usable Elephant/Tiger set also
includes, and the usable set has 241 further certificates.
