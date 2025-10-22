# Network Intrusion Detection using Graph Analysis

## Description
This project simulates a small network and uses graph centrality algorithms to detect abnormal nodes that might indicate intrusion or scanning behavior.

## How to Run

1. Create a virtual environment (optional but recommended):
   ```bash
   python -m venv venv
   source venv/bin/activate   # on macOS/Linux
   venv\Scripts\activate    # on Windows (PowerShell/CMD)
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Run the analysis:
   ```bash
   python src/intrusion_detection.py [options]
   ```

### Command Line Options

- `--data PATH`: Path to input CSV file (default: ./data/network_traffic.csv)
  - CSV must have columns: Source, Destination
- `--output DIR`: Output directory for results (default: ./output)
- `--quiet`: Suppress console output (still shows warnings/errors)
- `--log FILE`: Write log output to specified file

### Examples

Basic usage:
```bash
python src/intrusion_detection.py
```

With custom paths and logging:
```bash
python src/intrusion_detection.py --data custom_data.csv --output results --log analysis.log
```

4. Outputs will be in the specified output folder:
   - `report.pdf`: Detailed analysis with graph and metrics
   - `graph.png`: Network visualization
   - `flagged_nodes.csv`: List of suspicious nodes with scores

## Files
- `data/network_traffic.csv` - Sample traffic data
- `src/intrusion_detection.py` - Main script
- `output/` - Generated report & visualization
- `requirements.txt` - Python dependencies
- `tests/` - Test suite and sample data
  - `tests/data/sample.csv` - Small test dataset
  - `tests/test_intrusion_detection.py` - Unit tests

## Web Interface

For a user-friendly interface, you can run the web UI:

```bash
streamlit run src/ui.py
```

The web interface provides:
- Drag-and-drop CSV upload
- Interactive network visualization
- Real-time analysis results
- PDF report and CSV export
- Sample data format guide

## Testing

Run the test suite:
```bash
pytest tests/
```

The tests verify:
- Processing of sample network data
- Generation of reports and visualizations
- Handling of empty/invalid input
- Detection of suspicious nodes
