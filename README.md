# System 

Security Event Queue Simulator

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Project Structure](#project-structure)
- [Usage Guide](#usage-guide)

---

## Overview

The Security Event Queue Simulator (SIEM) is a Console  C application that:
- Automated Data Ingestion: Automatically restores pending security logs from disk into the system memory upon startup.

- -Priority-Based Coordination: Utilizes a Priority Queue (FIFO for equal severity) to ensure the most critical threats are mitigated first.

- Administrative Dashboard: Provides a real-time interface to manually monitor active threats, add urgent alerts, or remove false positives.

- Persistent Audit Logging: Guarantees zero data loss by serializing all unprocessed events back to a CSV report during system shutdown.

- All data is persisted in CSV files for easy viewing and portability.

---
## Project Structure

```
.../
├── Makefile              
├── log_manager.h
├── event_queue.h  
├── event_queue.c      
├── src/
├── main.c            
├── log_manager.c           
└── event_queue.c         
```

---

## Usage Guide
```bash
# Build
make

# Run
./program

# Clean build artifacts
make clean


