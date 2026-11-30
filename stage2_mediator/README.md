# S3-Guard Stage 2 reconstruction

This is a new, traceable reconstruction derived from the submitted dissertation,
the `Beyond Detection` manuscript, and surviving notebook outputs. It is not
recovered original source code.

The implementation provides the documented Chapter 8 score equations, explicit
decision gates, stable source identifiers, a SolidiFI-style JSON adapter, Solidity
compiler provenance, isolated PyEVM deployment, ABI-derived explicit probes, and
CSV/JSON output manifests. It deliberately does not claim to reproduce the missing
historical `mediator.py` or `evaluate_dynamic_stage.py` revisions.

The local runtime layer is validated only with synthetic artifacts. No recovered
benchmark contract is executed by this package unless an explicit future experiment
authorises it.

## Reconstruction environment

Create the dedicated environment with Python 3.12, then install the exact lock:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.lock
```

The candidate protocol is in `config/reconstruction_candidate_v1.json`. It requires
the project-local `solc 0.5.11` executable at `.solcx/solc-v0.5.11/solc.exe`; it does
not use `C:\Users\Shima\.solcx`. The candidate is deliberately not frozen and must
not be used to run the recovered benchmark until the recorded blockers are resolved.
# S3-Guard Stage-2 reconstruction

## Local dashboard

The dashboard is a new reconstruction tool, not the unrecovered historical
mediator or a replay of Chapter 8.  It only uses loopback Ganache or the clearly
labelled, explicit PyEVM fallback.  It does not connect to public networks.

Install the project dependencies in its dedicated virtual environment, then
install Ganache globally or make `ganache` available on `PATH`:

```powershell
.\.venv\Scripts\python.exe -m pip install -e .
npm install --global ganache
```

Start the dashboard from the project directory:

```powershell
.\.venv\Scripts\streamlit.exe run .\src\s3_guard_stage2\webapp.py
```

It will normally be available at `http://localhost:8501`.  The dashboard checks
Ganache before use.  You may start a loopback-only dashboard-managed instance
or start Ganache yourself; otherwise select the labelled PyEVM fallback.

Dashboard outputs are newly generated in `dashboard_runs/`, while uploaded or
pasted source is saved only as a separate copy in `dashboard_working_copies/`.
The mitigation workspace creates a separate patched source only after user
approval.  A passing compile, deployment, or probe does not prove a patch is
secure or behaviour-preserving.

