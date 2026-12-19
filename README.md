<div align="center">

# Risk Management (MONARC method) for iTop

**Information security risk analysis and treatment, inside your ITSM and CMDB.**

[![Release](https://img.shields.io/github/v/release/omidiyanto/itop-risk-management?logo=github&color=1d2bd8)](https://github.com/omidiyanto/itop-risk-management/releases/latest)
[![Release build](https://github.com/omidiyanto/itop-risk-management/actions/workflows/release.yml/badge.svg)](https://github.com/omidiyanto/itop-risk-management/actions/workflows/release.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-663399?logo=gnu)](LICENSE)

[![iTop 3.2+](https://img.shields.io/badge/iTop-3.2%2B_%28tested_on_3.3.0--1%29-ea7d1e)](https://www.combodo.com/itop)
[![PHP 8.1+](https://img.shields.io/badge/PHP-8.1%2B-777bb4?logo=php&logoColor=white)](https://www.php.net/)
![Interface language: English](https://img.shields.io/badge/Interface-English-2ea44f)
![Knowledge base languages: EN, FR, DE, NL](https://img.shields.io/badge/Knowledge_base-EN_%7C_FR_%7C_DE_%7C_NL-2ea44f)

[![Method: MONARC](https://img.shields.io/badge/Method-MONARC-c0392b)](https://www.monarc.lu/)
![ISO/IEC 27001:2022](https://img.shields.io/badge/ISO%2FIEC-27001%3A2022-0a7ea4)
![ISO/IEC 27005](https://img.shields.io/badge/ISO%2FIEC-27005-0a7ea4)

[Features](#features) · [Installation](#installation) · [Getting started](#getting-started) · [Security](#security) · [Tests](#tests) · [License](#license-and-attribution)

</div>

This iTop extension adds a **Risk Management** menu next to Incident, Problem and Change Management. It rebuilds the
[MONARC](https://www.monarc.lu/) risk analysis method (ISO/IEC 27005) with iTop's own objects, and includes the
ISO/IEC 27001:2022 statement of applicability.

## Features

- **MONARC knowledge base**: assets, threats, vulnerabilities, information and operational risk models, referentials
  (ISO 27002, ISO 27001:2022 Annex A, NIST, NIS) with mappings between their controls, an object library and analysis
  models.
- **Risk analysis**: asset tree with C/I/A impacts and consequences, information and operational risk sheets that are
  edited in place, threats assessment, trends questionnaire and risk maps.
- **Risk treatment**: treatment plan with validation and history, residual risk acceptance, risk owners, reviews and
  reassessment triggers.
- **Method** tab with the four MONARC stages: checklist, guides, context texts and trends questionnaire.
- **Documentation**: statement of applicability per referential, the seven MONARC deliverables as Word documents, and
  records of processing activities (GDPR).
- **Snapshots, restore, duplication, export and import** of analyses. MONARC export files can be imported too, encrypted
  ones included.
- **Change Management** (if installed): create a Change from a recommendation, and see in the Change which risk treatment
  it implements. With ITIL Change Management, a *Normal Change* is created, with the user who creates it as its *caller*.

## Requirements

- iTop 3.2 or later (tested on 3.3.0-1).
- PHP 8.1 or later with the `zip` and `openssl` extensions.
- The iTop module `itop-config-mgmt`. `itop-change-mgmt` or `itop-change-mgmt-itil` is optional.

## Installation

1. Download `itop-risk-management.zip` or `.tar.gz` from the
   [latest release](https://github.com/omidiyanto/itop-risk-management/releases/latest) and extract it into
   `<iTop>/extensions/`. From a shell on the server:

   ```sh
   cd <iTop>/extensions
   curl -fsSL https://github.com/omidiyanto/itop-risk-management/releases/latest/download/itop-risk-management.tar.gz | tar xz
   ```

   The result must be `<iTop>/extensions/itop-risk-management/extension.xml`.
2. Run the iTop setup (`<iTop>/setup/`, choose *Upgrade*) and select **Risk Management (MONARC method)** in the
   *extensions* step. The Change Management link is selected automatically when Change Management is installed.
3. The first installation imports the MONARC knowledge base, which takes about a minute. To import it again or to change
   the language of its labels, use *Risk Management > Import MONARC knowledge base* or the command below.
4. Restart the web server after the setup (for example `apache2ctl -k graceful`). Otherwise the APCu cache may still hold
   the old dictionary, and labels show up as keys such as `RiskMgmt:WS:Title`.
5. Give users one of these profiles. Which analyses they can open follows their allowed organizations.

   | Profile | For |
   |---|---|
   | **Risk Manager** | Managing the knowledge base, the models and the decisions |
   | **Risk Analyst** | Carrying out analyses |
   | **Risk Auditor** | Reading and exporting only |

**To update**, replace the `itop-risk-management` folder with the new version, then repeat steps 2 and 4. In production
mode, iTop keeps compiled Twig templates that only the setup clears.

> [!NOTE]
> This extension only adds the Risk Management menu and does not change the ticket modules.

### Knowledge base import from the command line

```sh
php extensions/itop-risk-management/itop-risk-management/cli/import-kb.php \
    --auth_user=<admin> --auth_pwd=<password> [--language=2]   # 1 FR, 2 EN, 3 DE, 4 NL
```

### Settings

In `config-itop.php`, section `itop-risk-management`:

| Setting | Default | Meaning |
|---|---|---|
| `kb_language` | `2` | Language of the knowledge base labels (1 FR, 2 EN, 3 DE, 4 NL) |
| `kb_import_on_install` | `true` | Import the knowledge base at the first installation |
| `import_max_size` | `52428800` | Maximum size of an imported analysis file, in bytes |

## Getting started

1. *Risk Management > New risk analysis*: choose the organization and a model (for example *Modelling CASES* or
   *Blank model*).
2. *Risk Management > Analysis workspace*: open the analysis and work through its tabs.

   | Tab | Purpose |
   |---|---|
   | **Method** | The four MONARC stages |
   | **Assets & impacts** | Add library objects, rate the consequences |
   | **Information risks**, **Operational risks** | Assess the risks |
   | **Threats assessment** | Probability and trend of each threat |
   | **Risk maps** | Current and residual risks by impact and likelihood |
   | **Implementation plan** | Recommendations and their implementation |
   | **Statement of applicability** | Controls per referential |
   | **Residual risk acceptance** | Decisions of the approvers |
   | **Deliverables** | Word documents |
   | **Snapshots & export** | Snapshots, duplication, export |

3. To import a MONARC file (`.json`, or an encrypted file with its password), use the import form on the Workspace page.
   Missing knowledge base items are created if the user is allowed to create them, all risk values are recalculated, and
   a list of warnings explains what could not be imported as is.

Everything is also available as ordinary iTop objects, which can be searched, exported (CSV, XLSX), put on dashboards and
traced in their history.

## Repository layout

| Path | Content |
|---|---|
| `itop-risk-management/` | Main module |
| `itop-risk-management-bridge-change/` | Link between recommendations and Change Management. Part of the extension; the setup enables it only if Change Management is installed |
| `tests/` | PHPUnit and browser tests (not in the release archives) |

## Security

- Every page requires a login. Rights are checked per class, object and attribute, and organizations that the user is not
  allowed to see are filtered out.
- Every change is a POST request with an iTop transaction id (CSRF protection). Form actions can be submitted only once.
- Values sent by the browser are validated against the data model: scales, enumerations and text lengths.
- Imported files are treated as untrusted data: their size is limited, their structure is checked, and only allowed
  classes and attributes are read.
- Exports can be encrypted (AES-256-GCM, PBKDF2-SHA256 key with 310,000 iterations).

## Limitations

- There is one knowledge base for all organizations, with labels in one language.
- MONARC's rights per analysis are replaced by iTop's profiles and allowed organizations.
- MOSP and the MONARC statistics module are not included.
- Snapshots and duplicates are copied directly in SQL, so the copied rows have no change history.
- Importing a file exported by this extension keeps the risk values of the file. Importing a MONARC file recalculates
  them.
- MONARC deliverables are imported without their documents, only with their settings. Generate the documents again in the
  Deliverables tab.

## Tests

The PHPUnit tests run inside the iTop container. PHPUnit is downloaded once and verified with a checksum.

```sh
ITOP_AUTH_USER=<admin> ITOP_AUTH_PWD=<password> tests/run-tests.sh   # all tests
tests/run-tests.sh --testsuite unit                                  # unit tests, without an iTop account
```

| Variable | Default | Meaning |
|---|---|---|
| `CONTAINER` | `itop-itop-1` | iTop container |
| `EXT_DIR` | `/var/www/html/extensions/itop-risk-management` | Extension folder in the container |
| `ITOP_URL` | `http://localhost/` | iTop URL used by the HTTP tests, from inside the container |

The integration tests create their own organization and delete it afterwards with everything in it. Run them on a test
instance.

The browser tests of the Workspace run in headless Chromium from the host. They need Node 22 or later, Chromium or Chrome
(or `CHROME_BIN`), and `docker` access to the iTop container. `ITOP_BROWSER_URL` is the URL of iTop from the host
(default `http://localhost:8081/`).

```sh
ITOP_AUTH_USER=<admin> ITOP_AUTH_PWD=<password> tests/run-e2e.sh
```

## Publishing a release

1. Set the new version in `extension.xml` and in both `module.*.php` files.
2. Push a tag with the same version: `git tag v1.0.0 && git push origin v1.0.0`.

The [release workflow](.github/workflows/release.yml) checks the version, runs the unit tests and publishes the archives
with their checksums.

## License and attribution

This extension is licensed under the [GNU AGPL v3](LICENSE).

The knowledge base and the method come from MONARC:

- Copyright (C) 2016-2026 Luxembourg House of Cybersecurity and the MONARC contributors.
- AGPL v3, <https://github.com/monarc-project>.

This extension is not affiliated with the MONARC project or with Combodo. The ISO/IEC 27001:2022 control titles are listed
for reference only. The full text of the ISO standards must be obtained from ISO.
