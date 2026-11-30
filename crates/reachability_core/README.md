# 🦀 Reachability Core (Rust + PyO3 Native Extension)

High-performance graph traversal and attack-path reachability engine implemented in Rust using `petgraph` and exported to Python via `pyo3`.

---

## ⚡ Architecture

- **Graph Storage**: `petgraph::graph::DiGraph<NodeData, EdgeData>`
- **Path Search**: Breadth-First & Dijkstra multi-hop attack path search discovering reachable Crown Jewels.
- **Risk Calculation**: Weighted CVSS severity vs. shortest traversable hop distance.
- **Python Bridge**: Zero-copy PyO3 bindings exposed as `reachability_core.ReachabilityGraph`.

---

## 🛠️ Building & Compiling

### 1. Install Rust Toolchain (If not already installed)
In Windows PowerShell:
```powershell
winget install Rustlang.Rustup
```
*(Or download directly from [rustup.rs](https://rustup.rs))*

After installing, restart your terminal to ensure `cargo` and `rustc` are on your PATH.

### 2. Build Native Extension with Maturin
From the project root:
```powershell
.\.venv\Scripts\python.exe -m maturin develop --manifest-path crates/reachability_core/Cargo.toml
```

This compiles the Rust code into a high-performance C-extension `.pyd` module inside `.venv\Lib\site-packages\reachability_core`.

---

## 🛡️ Automatic Fallback

If Rust is not yet installed on a machine, `src/reachability_core/__init__.py` automatically falls back to an identical pure-Python directed graph implementation. The web UI and REST API run without any compilation prerequisites!
