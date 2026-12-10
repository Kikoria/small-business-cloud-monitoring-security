# A Small Company's Transition from On-Premises to Cloud Resources

## A Modular Foundation for Infrastructure Monitoring and Vulnerability Assessment

Author: Joshua Murphy

Institution: Austin Community College

Course: Cybersecurity Capstone

## Project Overview

This repository accompanies a cybersecurity capstone investigating
the integration of open-source infrastructure monitoring, vulnerability
assessment, identity management, and managed cloud visualization.

The artifact provides a modular foundation for small organizations
preparing for incremental cloud adoption.

## Research Question

How can a small business leverage open-source technologies and
cloud-based services to establish a modular monitoring and vulnerability
assessment foundation that supports an incremental transition from
on-premises resources to cloud infrastructure?

## Technology Stack

- Prometheus
- Grafana Alloy
- Grafana Cloud
- Windows Exporter
- Node Exporter
- Greenbone Community Edition / OpenVAS
- Keycloak
- Docker and Docker Compose
- Python
- PowerShell
- PSAppDeployToolkit

## Repository Structure

| Directory | Purpose |
|---|---|
| monitoring | Infrastructure monitoring and endpoint deployment |
| security-assessment/greenbone | Greenbone deployment configuration |
| security-assessment/automation | Assessment and reporting automation |
| identity-management/keycloak | Identity provider configuration |
| grafana/dashboards | Exported Grafana dashboard definitions |
| documentation | Supporting implementation documentation |

The enterprise platform source and regression tests are located under:

security-assessment/automation/staging/enterprise-platform/

Additional historical reference and candidate implementations are
retained for technical and regression testing context. Their inclusion
does not imply production approval.

## Account Configuration

See documentation/account-setup.md.

## Regression Testing

See documentation/regression-testing.md.

The repository preserves application source, regression test files,
dependency manifests, and selected synthetic fixtures.

## Experimental Results

The laboratory investigation demonstrated cross-platform infrastructure
monitoring, centralized cloud metrics, endpoint inventory, completed
Windows and Linux vulnerability assessments, and centralized
vulnerability reporting.

Reliable unattended recurring assessment completion was not fully
established across both operating systems.

## Project Scope

This artifact is a foundation for migration preparation. It is not
a complete cloud migration, production-ready enterprise product,
penetration testing platform, automated remediation system, or
formal compliance certification solution.

## Security Considerations

Operational credentials, private keys, authentication databases,
active authorization state, and sensitive runtime data are excluded
from the intended publication.

Environment-specific configuration must be reviewed and supplied by
the deploying organization.

Only assess resources for which explicit authorization has been granted.

Do not execute deployment, provisioning, scheduling, or live assessment
utilities merely to validate this repository.

## Known Limitations

- Limited laboratory deployment scope.
- Recurring assessment reliability requires further validation.
- Historical report correlation may depend on IP addresses.
- Production scalability has not been evaluated.
- Complete workload migration has not been evaluated.
- Generated runtime state and installed third-party binaries are excluded.
- The published configuration requires environment-specific setup.

## Citation

Citation metadata is provided in CITATION.cff.

Use the versioned capstone release when referencing this artifact.

## Third-Party Software

Third-party components remain subject to their respective licenses.
Review applicable licensing and redistribution requirements before use.