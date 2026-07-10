# Adaptive Trust Engine Architecture

## Component Diagram

```mermaid
graph TD
    Client[Client / Device] -->|1. HTTP Request| Nginx[Nginx Gateway]
    Nginx -->|2. Auth Request| ATE[Adaptive Trust Engine]
    
    subgraph Core Intelligence Plane
        ATE
    end
    
    subgraph Infrastructure Plane
        Keycloak[Keycloak IdP]
        Redis[(Redis Cache)]
        PG[(PostgreSQL Audit Log)]
        OPA[Open Policy Agent]
    end
    
    ATE <-->|3. Identity Parse| Keycloak
    ATE -->|4. Persist Audit| PG
    ATE -->|5. Trust Context JSON| OPA
    OPA -->|6. Boolean Decision| ATE
    ATE -->|7. Auth Response & Headers| Nginx
    Nginx -->|8. Proxied Traffic| Backend[Protected APIs]
```

## Zero Trust Workflow
1. Nginx intercepts all traffic.
2. The Engine evaluates the context across parallel analyzers.
3. Trust and Risk scores are mathematically computed.
4. OPA validates the deterministic boolean rules.
5. The decision is logged to PostgreSQL and metrics exposed to Prometheus.
6. Identity metadata is propagated downstream.
