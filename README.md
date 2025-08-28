# MITM Attack Analysis Framework

## Comparative MITM Security Analysis of Idemix and BBS+ Anonymous Credential Protocols

A comprehensive research framework for analyzing Man-in-the-Middle attack resistance in anonymous credential protocols through mixed-methods evaluation combining formal verification, implementation analysis, and empirical network testing.

## Overview

This framework provides systematic comparative security analysis of anonymous credential protocols with focus on MITM attack resilience. The implementation supports the dissertation research "Comparative MITM Security Analysis of Idemix and BBS+ Anonymous Credential Protocols."

### Key Features

- **Formal Verification**: Z3-based security modeling and theorem proving
- **Implementation Analysis**: Automated security auditing of protocol implementations
- **Network Attack Simulation**: Comprehensive MITM attack testing under realistic conditions
- **Statistical Analysis**: Rigorous comparative evaluation with hypothesis testing
- **Automated Reporting**: Publication-ready analysis reports and visualizations

## Architecture

```
├── mitm_analysis_framework.py      # Core analysis engine and statistical evaluation
├── formal_verification_tools.py   # Z3-based formal security verification
├── advanced_attack_simulator.py   # Network-level MITM attack simulation
├── dissertation_runner.py         # Main orchestration and report generation
└── outputs/                       # Generated reports and analysis results
```

## Installation

### Prerequisites

- Python 3.8+
- 8GB RAM minimum (16GB recommended for large-scale analysis)
- Network interface for attack simulation (isolated environment required)

### Dependencies

```bash
pip install pandas numpy matplotlib seaborn z3-solver networkx scipy
pip install cryptography scapy asyncio logging dataclasses enum pathlib
pip install datetime statistics random hashlib hmac struct socket ssl threading
```

## Quick Start

### Basic Analysis

```bash
python dissertation_runner.py
```

This will execute the complete analysis pipeline and generates comprehensive reports in the `outputs/` directory.

### Individual Components

```bash
# Run core MITM analysis only
python mitm_analysis_framework.py

# Execute formal verification
python formal_verification_tools.py

# Network attack simulation
python advanced_attack_simulator.py
```

## Configuration

### Protocol Selection

The framework analyzes Idemix and BBS+ signatures by default. Protocol parameters can be modified in the respective simulator classes:

```python
# Idemix configuration
class IdemixProtocol:
    def __init__(self):
        self.key_size = 2048        # RSA key size
        self.rounds = 3             # Protocol rounds
        
# BBS+ configuration  
class BBSPlusProtocol:
    def __init__(self):
        self.curve = "BLS12-381"    # Pairing curve
        self.rounds = 1             # Single-round protocol
```

### Attack Parameters

Network attack simulation parameters:

```python
# Network conditions
NetworkCondition.HIGH_LATENCY: 0.3     # 30% severity
NetworkCondition.PACKET_LOSS: 0.02     # 2% loss rate
NetworkCondition.JITTER: 0.4           # 40% jitter severity

# Attack types
AttackType.PASSIVE_EAVESDROP           # Traffic analysis
AttackType.ACTIVE_MANIPULATION         # Message modification
AttackType.TIMING_CORRELATION          # Timing-based attacks
```


## Output Files

The framework generates multiple output files:

### Primary Reports
- `final_dissertation_report.json` - Comprehensive analysis summary
- `analysis_dashboard.html` - Interactive results dashboard
- `dissertation_report.tex` - LaTeX-formatted academic report

### Data Files
- `mitm_analysis_results.csv` - Core analysis raw data
- `network_analysis_results.csv` - Network simulation results
- `formal_verification_report.json` - Formal verification outcomes

### Visualizations
- `implementation_analysis_plots.png` - Security comparison charts
- `network_security_analysis.png` - Attack effectiveness visualizations

## Research Methodology

The framework implements a mixed-methods approach:

1. **Formal Verification Phase**: Mathematical security modeling using Z3 theorem prover
2. **Implementation Analysis Phase**: Security audit of reference implementations
3. **Empirical Testing Phase**: Network attack simulation under controlled conditions
4. **Statistical Analysis Phase**: Comparative evaluation with rigorous hypothesis testing

## Performance Considerations

### System Requirements

- **Minimum**: 4 cores, 8GB RAM, 10GB storage
- **Recommended**: 8 cores, 16GB RAM, 50GB storage
- **Large-scale analysis**: 16 cores, 32GB RAM, 100GB storage


