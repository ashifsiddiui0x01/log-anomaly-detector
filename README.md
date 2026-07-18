# Log Anomaly Detector

Detect suspicious patterns in authentication and web server logs for SOC-style analysis.

## Features

- Failed login burst detection
- Suspicious path scanning (SQLi, path traversal)
- IP-based anomaly scoring
- CSV/JSON export

## Installation

```bash
git clone https://github.com/ashifsiddiui0x01/log-anomaly-detector.git
cd log-anomaly-detector
pip install -r requirements.txt
```

## Usage

```bash
python log_anomaly_detector.py access.log
python log_anomaly_detector.py auth.log --type auth
python log_anomaly_detector.py access.log --output alerts.json
```

## Author

**Ashif Siddiqui** — [@ashifsiddiui0x01](https://github.com/ashifsiddiui0x01)

## License

MIT
