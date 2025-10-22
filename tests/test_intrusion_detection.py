import pytest
from pathlib import Path
import pandas as pd
import networkx as nx
from src.intrusion_detection import run

@pytest.fixture
def sample_data_path():
    return Path(__file__).parent / "data" / "sample.csv"

@pytest.fixture
def temp_output_dir(tmp_path):
    return tmp_path / "output"

def test_run_with_sample_data(sample_data_path, temp_output_dir):
    """Test end-to-end run with sample data."""
    # Run analysis
    run(sample_data_path, temp_output_dir)
    
    # Check outputs exist
    assert (temp_output_dir / "report.pdf").exists()
    assert (temp_output_dir / "graph.png").exists()
    assert (temp_output_dir / "flagged_nodes.csv").exists()
    
    # Verify flagged nodes
    flagged = pd.read_csv(temp_output_dir / "flagged_nodes.csv")
    assert not flagged.empty, "Expected at least one flagged node"
    assert "192.168.1.2" in flagged["Node"].values, "Expected 192.168.1.2 to be flagged (high centrality)"

def test_run_with_empty_data(temp_output_dir, tmp_path):
    """Test handling of empty input data."""
    # Create empty CSV
    empty_csv = tmp_path / "empty.csv"
    pd.DataFrame(columns=["Source", "Destination"]).to_csv(empty_csv, index=False)
    
    # Run analysis
    run(empty_csv, temp_output_dir)
    
    # Check outputs exist (should be created even if empty)
    assert (temp_output_dir / "report.pdf").exists()
    assert (temp_output_dir / "flagged_nodes.csv").exists()
    
    # Verify no flagged nodes
    flagged = pd.read_csv(temp_output_dir / "flagged_nodes.csv")
    assert flagged.empty, "Expected no flagged nodes for empty input"

def test_invalid_data_file():
    """Test handling of missing data file."""
    with pytest.raises(SystemExit):
        run("nonexistent.csv", Path("output"))

def test_invalid_csv_columns(temp_output_dir, tmp_path):
    """Test handling of CSV with wrong columns."""
    # Create CSV with wrong columns
    bad_csv = tmp_path / "bad.csv"
    pd.DataFrame({"A": [1], "B": [2]}).to_csv(bad_csv, index=False)
    
    with pytest.raises(SystemExit):
        run(bad_csv, temp_output_dir)