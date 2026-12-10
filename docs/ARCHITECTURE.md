# System Architecture & Integration Boundaries

## Logical Data Flow
```
Citizens (Android / iOS / Web) ---> Edge WAF / Rate Limiter ---> FastAPI Gateway
                                                                    |
        +---------------------------+-------------------------------+
        |                           |                               |
  Message NLP Engine         Transaction ML Ensemble         URL / QR / Image Scanner
 (17+ Languages + Rules)   (XGB + LGBM + RF + Iso + AE)    (Homoglyphs + Brand Spoof)
        |                           |                               |
        +---------------------------+-------------------------------+
                                    |
                     Risk Scoring & Alert Broadcaster (/ws/alerts)
                                    |
         +--------------------------+--------------------------+
         |                                                     |
  National Fraud Reporting (Encrypted)               Fraud Network Graph (GNN Risk Prop)
  [Quarantined from ML auto-retrain]                [verified_evidence vs suspected_correlation]
         |                                                     |
         +--------------------------+--------------------------+
                                    |
            Government SOC Command (RBAC + MFA + Hash-Chained Audit Ledger)
```

## Authorized Bank / PSP Integration Architecture
- `AuthorizedPSPAdapter` in `backend/app/ai/transaction_engine.py` defines the integration boundary.
- In `simulated_psp_sandbox` mode (default), transactions are scored asynchronously from simulated or user-submitted payloads without intercepting live NPCI rails.
- In production (`authorized_psp_production`), the scoring microservice sits behind an mTLS service mesh invoked synchronously by an authorized PSP risk switch prior to MPIN settlement.
