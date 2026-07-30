# Security

## Data-handling defaults

The dashboard adapter is designed to return operational metadata rather than
conversation content.

- Raw automation error details are reduced to a small category.
- Prompts, model responses, source code, and runtime session keys are not part
  of the Automation Operations response.
- Conversation contracts whitelist operational metadata and never return
  `session_api_key`, organization contact details, sandbox credentials, or
  organization-level agent settings.
- Contributor identifiers are replaced with ranked, anonymous labels.
- Security events are inspected server-side. Raw commands, observations, and
  event payloads are not returned to the browser.
- Cross-origin browser access is disabled unless an administrator explicitly
  configures `DASHBOARD_CORS_ORIGINS`.
- The Helm workload does not mount a Kubernetes service-account token and runs
  as a non-root user with a read-only root filesystem.
- API credentials are supplied through environment variables or Kubernetes
  Secret references, never committed values.

The legacy prototype routes remain available during migration and should not be
exposed broadly until their content and authorization model are replaced by the
normalized dashboard contract.

## Deployment guidance

Use a dedicated credential with the least privilege supported by the target
OpenHands version. Restrict network ingress to authenticated administrators and
egress to the configured OpenHands endpoint.

Do not enable public or anonymous dashboard access. Place the service behind the
organization's ingress authentication or SSO layer.

## Security signals

Pattern matches and model-provided risk labels are heuristic **signals**. They
are not verified policy decisions, blocked actions, or audit evidence. An
authoritative security dashboard requires structured policy events generated
independently of the model.

## Reporting

Do not open a public issue for a vulnerability that could expose credentials or
customer data. Contact the repository owner privately with reproduction steps
and the affected version.
