# Import an OWASP Threat Model Library Threat Model — Read the JSON and Open the Six Bundled Models

**English** | [日本語](owasp-threat-model-library.ja.md)

> OWASP is a trademark of the OWASP Foundation. This page explains how to import an OWASP Threat Model Library JSON file (schema v1.0.2) into CyberRiskScape.
> It is not provided, certified, or endorsed by OWASP; the use of the name is descriptive.
> The six bundled templates are conversions of models published in the Threat Model Library. Their text is the work of the original contributors (MIT License),
> and each models a third-party product as its contributor saw it. They are not statements by that product's vendor or by this project.

---

## 1. What this page covers and prerequisites

- How to import a JSON file in the OWASP Threat Model Library schema v1.0.2 as a CyberRiskScape project (from the screen, or with `import-tml` on the CLI)
- **What goes where.** Because the purpose is migration, **no information is dropped** (what cannot be mapped is kept in descriptions and annotations)
- What it means that **types are not guessed**, and what to check after importing
- The six bundled templates (models actually published upstream)
- The **limits**

**Prerequisites**

- Upstream is <https://github.com/OWASP/www-project-threat-model-library>. CyberRiskScape reads JSON files in schema v1.0.2 (`threat-model.schema.json`).
- The screen alone is enough. To use the CLI, Node.js must run and the CLI must be built (`npm ci && npm run build:cli`).
- The JSON is only read in your own browser (or the CLI). It is not sent anywhere.

**Where this format stands (per the official statements at the time of writing, 2026-12-10)**

- What the OWASP Developer Guide calls "TM-BOM" today is this **Threat Model Library schema**.
- CycloneDX 2.0 plans a specification for threat models, which is the TM-BOM in the original sense. As of writing it is **not yet released**.
- In the upstream repository, a direction is under discussion (a draft pull request) to make the CycloneDX 2.0 form the primary format and treat the current schema as a legacy format. The format is still moving.
- For this reason CyberRiskScape supports **import only**. There is no export (CyberRiskScape to this format).

**Knowledge assumed by this page**: the operations in [Getting Started](getting-started.md) and [Reading the Threat Panel](reading-threats.md).

---

## 2. Steps

### 2.1 Import from the screen

1. Open **Template** and choose the **Import** tab.
2. Press **"Select .json (OWASP Threat Model Library)"** and choose the JSON file.
3. The counts (nodes, flows, boundaries, annotations, threats, mitigation statuses) and the **number of items to review** are shown.

   ![Result of importing a JSON file (the published Husky AI model)](../assets/guide/en/owasp-threat-model-library/01-import.png)

4. When you apply it, **the current project is replaced with the imported content** (you are asked to confirm). Save the project first if you need it.

### 2.2 Import with the CLI

```bash
node dist-cli/main.js import-tml model.json --out project.json
node dist-cli/main.js analyze project.json
```

- `--out`: the imported project JSON. You can open it from **Template** → **Import** on the screen. It also works as input to other commands such as `analyze`.
- `--locale en`: writes node descriptions and annotations in English (the default is Japanese).
- The counts and the elements to review (name and reason) are printed to standard error.

### 2.3 Open a bundled template

The six templates in §5 are already-imported project JSON files. Open them from **Template** → **Import** on the screen.

---

## 3. What goes where

| Threat Model Library | CyberRiskScape | Notes |
|---|---|---|
| Zones (`trust_zones`) | Boundaries | The kind comes from the mapping table. Otherwise a basic boundary (Internal) is used and it is marked for review |
| Users and external parties (`actors`) | Nodes | Type: see §4 |
| Components (`components`) | Nodes | Type: see §4. The source model has no type |
| Data stores (`data_stores`) | Nodes | Type: see §4 |
| Data flows (`data_flows`) | Flows (same direction as the source) | The name, description, and original attributes are kept |
| `encrypted` of a data flow | Flow encryption (true to TLS, otherwise Plain) | If not set, it is treated as Plain (the bad value) |
| Authentication methods of a trust boundary (`trust_boundaries`) | Flow authentication | Mapped from the boundary that matches the pair of zones at both ends (§4) |
| Whether both ends are in the same zone | Flow network (same: VPC, different: Internet) | The same idea as the .tm7 import |
| Threats (`threats`) | **Manual threats** | Linked to the affected component. Severity is the highest level among the risks that include the threat (Medium if none) |
| Controls (`controls`) | **Mitigation status** of the threat | All controls that apply are active: Implemented; all wont_do: Rejected; otherwise: Required |
| Anything that does not fit above | Node descriptions and annotations | §3.1 |

CyberRiskScape does **not judge** the imported threats. A manual threat is stored as a record of the source model (the original fields are kept without reinterpretation).
Check the threats that CyberRiskScape's own engine raises separately, with `analyze` or the threat panel.

![Card of an imported threat (manual threat and mitigation status)](../assets/guide/en/owasp-threat-model-library/03-card.png)

### 3.1 What cannot be mapped is kept in descriptions and annotations

The following have no matching field in CyberRiskScape, so **they are kept as the original text in node descriptions and annotations in the project**.

- Model information (`scope`: business criticality, data sensitivity, exposure, tier; versions, dates, links)
- The full text of the model's description, purpose, and assumptions (the project info has length limits)
- Per trust boundary: authentication, authorization, tokens, and logout
- Threat personas (`threat_personas`), risks (`risks`), and the list of controls (`controls`)
- Data sets (`data_sets`) whose placement cannot be identified
- The diagram source (`diagrams`) and extensions (`extensions`)
- Data flow attributes (such as `has_sensitive_data`)

Annotations and descriptions carry a `[TML]` mark.

---

## 4. Types are not guessed

The components (`components`) of the Threat Model Library have **no type** (only a title and a description). Guessing a type from the title would change which threat rules apply,
so CyberRiskScape **does not guess**.

- By default, users and external parties become External entity, components become Process, and data stores become Data store (all basic DFD types), and they get a **"check the type" mark (`[TML] Review`)**.
- **When you change an element to the type that matches reality, that type's threat rules apply.** Until you do, the threats raised are those of the basic type.
- **Authentication is mapped conservatively.** From the authentication methods of the trust boundary that matches the pair of zones at both ends, it is mapped to Password, Token, or Certificate.
  When the strength of a method cannot be told from the source model it becomes Password, and when there are several methods the weaker one is used.
- **A flow with no boundary information is treated as "no authentication".** This follows CyberRiskScape's policy that an unset value is treated as the bad value. Enter the real value and the matching threat disappears.

### 4.1 In the six bundled models, only some types are assigned

Only for the six templates in §5, a person read the source model and assigned types to the elements whose role clearly matches (for example user, gateway, storage, and secrets vault).
**Only some elements got a type; the rest remain basic types.** Internal parts of a product and broad-role services were not mapped.
Where the source model clearly states what a data store holds, that **data asset is placed inside it** (logs in a log store, credentials in a credential store, personal data and configuration data in a database of user accounts and configuration).
The import feature does not guess these; they come from a mapping table (bundled data) made for the bundled templates. When you import your own JSON, such types are not assigned.

---

## 5. The six bundled templates

Six models published in the Threat Model Library are converted and bundled (upstream commit f1f60cc, as of 2026-12-02).
The layout was generated automatically during conversion.

| Source model | Japanese | English |
|---|---|---|
| Husky AI | [`owasp-tml-husky-ai.ja.json`](templates/owasp-tml-husky-ai.ja.json) | [`owasp-tml-husky-ai.en.json`](templates/owasp-tml-husky-ai.en.json) |
| HashiCorp Vault | [`owasp-tml-hashicorp-vault.ja.json`](templates/owasp-tml-hashicorp-vault.ja.json) | [`owasp-tml-hashicorp-vault.en.json`](templates/owasp-tml-hashicorp-vault.en.json) |
| Kata Containers — Hardware Virtualisation Isolation Layer | [`owasp-tml-kata-containers.ja.json`](templates/owasp-tml-kata-containers.ja.json) | [`owasp-tml-kata-containers.en.json`](templates/owasp-tml-kata-containers.en.json) |
| DevArmor-Forge App Integration | [`owasp-tml-devarmor-jira-integration.ja.json`](templates/owasp-tml-devarmor-jira-integration.ja.json) | [`owasp-tml-devarmor-jira-integration.en.json`](templates/owasp-tml-devarmor-jira-integration.en.json) |
| Ephemeral Browser Isolation Platform | [`owasp-tml-ephemeral-browser-isolation.ja.json`](templates/owasp-tml-ephemeral-browser-isolation.ja.json) | [`owasp-tml-ephemeral-browser-isolation.en.json`](templates/owasp-tml-ephemeral-browser-isolation.en.json) |
| Electrum Wallet + Exchange + Blockchain Integration | [`owasp-tml-cryptocurrency-wallet.ja.json`](templates/owasp-tml-cryptocurrency-wallet.ja.json) | [`owasp-tml-cryptocurrency-wallet.en.json`](templates/owasp-tml-cryptocurrency-wallet.en.json) |

- The Japanese and English versions differ in the language of the descriptions and annotations added at import (`--locale`). The body text of the source models is left in the original wording.
- The body text (names, descriptions, threats, controls) is **the work of the original contributors** under the MIT License. Attribution is in the bundled NOTICE.
- Each models a third-party product as its contributor saw it. They are not the views of that product's vendor or of this project.
- The six are real schema v1.0.2 models. The import behavior was checked against these real models.

---

## 6. What to check after importing

1. **Look at `[TML] Review`.** It marks elements and zones whose type could not be guessed, and data flows that are not connected.

   ![The imported diagram (automatic layout) and the annotations below it](../assets/guide/en/owasp-threat-model-library/02-canvas.png)

2. **Change the types to match reality.** Once you do, that type's threat rules apply.
3. **Look at the "assumed because unset" threats.** Enter the real authentication method, encryption, attack surface, and operational posture, and the assumed threats disappear.
4. **Record the source model's decisions again.** The manual threats and mitigation statuses were mapped from the source model's values. Record them again as CyberRiskScape's response policy and implementation status.

---

## 7. Limits

- **There are no coordinates**, so the diagram is laid out automatically (zones side by side, a grid inside each zone). Flows may overlap, and you are expected to rearrange them.
- **Broken references** in the source model (a flow pointing to an element that does not exist, an undefined zone) are kept in annotations and marked for review.
- In a model where a threat **names no affected component**, that threat becomes a project-wide threat (it is not attached to a specific node).
- Types are not guessed (§4). Right after import, the threats are mostly those of the basic types.
- The migration report (`migration-report`) is for .tm7 only and does not support this import.
- **There is no export** (CyberRiskScape to a Threat Model Library JSON).
- Versions other than schema v1.0.2 and the CycloneDX 2.0 form are not read.
- Importing from the screen replaces the current project.

---

## 8. References and related pages

- Threat Model Library (upstream): <https://github.com/OWASP/www-project-threat-model-library>
- OWASP Developer Guide, "Threat Model Library": <https://devguide.owasp.org/en/04-design/01-threat-modeling/06-threat-model-library/>
- CycloneDX: <https://cyclonedx.org/>
- OWASP is the name of the OWASP Foundation and CycloneDX the name of the CycloneDX project. The use is descriptive and does not imply that either provides, certifies, or endorses this feature.

Read next:

- [Migrating a Microsoft Threat Modeling Tool Threat Model](threat-modeling-tool.md) — the same kind of migration import (.tm7) and the migration report
- [Reading the Threat Panel](reading-threats.md) — the "assumed because unset" mark and recording response policy and implementation status
- [Integrations](integrations.md)
