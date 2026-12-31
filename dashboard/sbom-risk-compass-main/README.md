# SecureGate

SecureGate is a DevSecOps dashboard demo for exploring security findings, risk analytics, scanner summaries, build comparisons, software inventory, policy decisions, and pipeline activity.

> **Demo only:** all findings, scan results, builds, inventory, and pipeline runs are illustrative sample data. SecureGate is not connected to production systems or real security tools.

## Features

- **Overview:** sample security metrics, risk distribution, scanner activity, and recent pipeline runs.
- **Security findings:** browse, search, filter, sort, and review sample findings. Search and filter state can be shared in the page URL.
- **Security scanners:** inspect planned scanner entries and their illustrative reports; no scanner is launched.
- **Risk analytics:** review sample risk distribution and trends.
- **Build history:** compare sample builds and their recorded security posture.
- **Security regression:** inspect sample findings labeled as new, existing, resolved, or rising in risk.
- **SBOM explorer:** review sample software components, licenses, and vulnerability references. No earlier inventory snapshot is included, so historical dependency changes are unavailable.
- **Policy management:** toggle sample policy rules and run a local evaluation against the included findings.
- **Pipeline runs:** inspect the sample pipeline stages and logs, or simulate a demo run in the current page session.
- **Settings:** view the demonstration workspace and the planned FastAPI integration point.

## Risk scoring

When both CVSS and EPSS values are present, the demo calculates the risk score as `CVSS × EPSS` and rounds the result to two decimal places. If either value is missing, the score is shown as **Incomplete**.

| Risk band |            Score |
| --------- | ---------------: |
| Low       |        below 2.5 |
| Medium    | 2.5 to below 5.0 |
| High      | 5.0 to below 7.5 |
| Critical  |    7.5 or higher |

## Demo data and limitations

- Findings, scanners, builds, SBOM components, policies, and pipeline runs are bundled example records.
- Policy changes, evaluations, and simulated pipeline runs stay local to the current page session. They are not sent to an external policy engine, CI service, or scanner.
- The FastAPI details in Settings are a future connection point only. No API, database, sign-in flow, or production records are connected.
- No live scans or alerts are running.

## Pages

| Page                | Path           |
| ------------------- | -------------- |
| Overview            | `/`            |
| Security findings   | `/findings`    |
| Security scanners   | `/scanners`    |
| Risk analytics      | `/risk`        |
| Build history       | `/builds`      |
| Security regression | `/regressions` |
| SBOM explorer       | `/sbom`        |
| Policy management   | `/policies`    |
| Pipeline runs       | `/pipelines`   |
| Settings            | `/settings`    |

## Run locally

Install the project dependencies and start the development server:

```sh
bun install
bun run dev
```

## Build and tests

Create a production build:

```sh
bun run build
```

Run the automated tests:

```sh
bun run test --maxWorkers=2
```

The test suite covers risk scoring, sample policy evaluation, and dashboard route matching.

## Technology

- React and TypeScript
- TanStack Start and TanStack Router
- Tailwind CSS
- Recharts for dashboard charts
