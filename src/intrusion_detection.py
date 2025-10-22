import networkx as nx
import matplotlib.pyplot as plt
import pandas as pd
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from pathlib import Path
import os
import argparse
import sys
import logging


def safe_print(*args, file=None, **kwargs):
    """Print wrapper that falls back to replacing non-encodable characters for some consoles.

    It attempts a regular print first; on UnicodeEncodeError it encodes using backreplace.
    """
    try:
        print(*args, file=file, **kwargs)
    except UnicodeEncodeError:
        # Fallback: encode each arg to utf-8 with backslashreplace, then decode to str
        safe_args = []
        for a in args:
            if isinstance(a, str):
                safe_args.append(a.encode('utf-8', 'backslashreplace').decode('utf-8'))
            else:
                try:
                    safe_args.append(str(a))
                except Exception:
                    safe_args.append(repr(a))
        print(*safe_args, file=file, **kwargs)


def run(data_file: Path | str | None = None, output_dir: Path | str | None = None) -> None:
    # determine repository root (two levels up from this file: src/ -> repo root)
    repo_root = Path(__file__).resolve().parent.parent

    data_path = Path(data_file) if data_file else repo_root / "data" / "network_traffic.csv"
    out_dir = Path(output_dir) if output_dir else repo_root / "output"
    out_dir.mkdir(parents=True, exist_ok=True)

    logging.info(f"Processing network traffic from: {data_path}")
    logging.info(f"Output directory: {out_dir}")

    if not data_path.exists():
        logging.error(f"Data file not found: {data_path}")
        sys.exit(1)

    # ===== 1. Load Data =====
    df = pd.read_csv(data_path)

    # ===== 2. Build Graph =====
    G = nx.DiGraph()
    if not df.empty:
        # Expecting columns named 'Source' and 'Destination'
        if "Source" not in df.columns or "Destination" not in df.columns:
            logging.error("Expected columns 'Source' and 'Destination' in CSV")
            sys.exit(1)
        for _, row in df.iterrows():
            G.add_edge(row["Source"], row["Destination"])

    # ===== 3. Compute Centrality Metrics =====
    degree_centrality = nx.degree_centrality(G)
    betweenness = nx.betweenness_centrality(G)
    closeness = nx.closeness_centrality(G)

    result_df = pd.DataFrame({
        "Node": list(G.nodes()),
        "Degree Centrality": [degree_centrality.get(n, 0.0) for n in G.nodes()],
        "Betweenness": [betweenness.get(n, 0.0) for n in G.nodes()],
        "Closeness": [closeness.get(n, 0.0) for n in G.nodes()]
    })

    suspicious_label = "\u26a0\ufe0f Suspicious"
    normal_label = "Normal"

    # ===== 4. Detect Suspicious Nodes =====
    # Add suspicion score (average of metrics)
    if not result_df.empty:
        result_df["Suspicion Score"] = result_df[["Degree Centrality", "Betweenness", "Closeness"]].mean(axis=1)
        result_df.sort_values(by="Suspicion Score", ascending=False, inplace=True)
        
        threshold = result_df["Suspicion Score"].mean() + result_df["Suspicion Score"].std()
        result_df["Flag"] = result_df["Suspicion Score"].apply(lambda x: suspicious_label if x > threshold else normal_label)
    else:
        # empty results
        result_df["Suspicion Score"] = pd.Series(dtype=float)
        result_df["Flag"] = pd.Series(dtype=str)    # ===== 5. Visualize Graph =====
    graph_image = out_dir / "graph.png"
    plt.figure(figsize=(8, 6))
    pos = nx.spring_layout(G, seed=42) if len(G) > 0 else {}
    node_colors = []
    for n in G.nodes():
        flag_val = result_df.loc[result_df["Node"] == n, "Flag"].values
        is_suspicious = False
        if len(flag_val) > 0 and flag_val[0] == "\u26a0\ufe0f Suspicious":
            is_suspicious = True
        node_colors.append('red' if is_suspicious else 'skyblue')

    if len(G) > 0:
        nx.draw(G, pos, with_labels=True, node_color=node_colors, node_size=1500, arrowsize=15)
        plt.title("Network Communication Graph")
        plt.savefig(graph_image, format="png", bbox_inches="tight")
        plt.close()
    else:
        print("No edges/nodes to draw in graph (empty input). Skipping graph image.")

    # ===== 6. Generate PDF Report =====
    pdf_path = out_dir / "report.pdf"
    doc = SimpleDocTemplate(str(pdf_path), pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("<b>Network Intrusion Detection Report</b>", styles["Title"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph("This report identifies potential intrusions based on graph analysis of network connections. Suspicious nodes are those with abnormally high centrality values.", styles["Normal"]))
    story.append(Spacer(1, 12))

    # Add table
    table_data = [["Node", "Degree", "Betweenness", "Closeness", "Suspicion Score", "Flag"]]
    for _, r in result_df.iterrows():
        table_data.append([
            r["Node"],
            f"{r['Degree Centrality']:.3f}",
            f"{r['Betweenness']:.3f}",
            f"{r['Closeness']:.3f}",
            f"{r['Suspicion Score']:.3f}",
            r["Flag"]
        ])

    t = Table(table_data)
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.lightblue),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
        ('BACKGROUND', (0, 1), (-1, -1), colors.whitesmoke),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
    ]))
    story.append(t)
    story.append(Spacer(1, 20))

    # Add explanation
    story.append(Paragraph("<b>Explanation:</b>", styles["Heading2"]))
    story.append(Paragraph(
        "Nodes marked as \u26a0\ufe0f Suspicious have unusually high communication activity or occupy key positions in the network graph. "
        "Such nodes might indicate potential intrusions (e.g., network scanning, DDoS, or abnormal behavior).", styles["Normal"]))
    story.append(Spacer(1, 20))

    # Add graph image if it exists
    story.append(Paragraph("<b>Network Graph:</b>", styles["Heading2"]))
    if graph_image.exists():
        story.append(Image(str(graph_image), width=450, height=350))
    else:
        story.append(Paragraph("Graph image not available.", styles["Normal"]))

    doc.build(story)

    # ===== 7. Export flagged nodes to CSV =====
    flagged_csv = out_dir / "flagged_nodes.csv"
    result_df[result_df['Flag'] == suspicious_label][['Node', 'Suspicion Score']].to_csv(flagged_csv, index=False)

    safe_print(f"Report generated successfully: {pdf_path}")
    safe_print(f"Flagged nodes exported to: {flagged_csv}")
    safe_print("Suspicious Nodes:")
    # Avoid printing objects with characters that may cause encoding errors in some consoles
    suspicious_df = result_df[result_df['Flag'] == suspicious_label][['Node', 'Suspicion Score']]
    if not suspicious_df.empty:
        # Convert to string safely replacing unencodable characters if needed
        safe_print(suspicious_df.to_string(index=False))
    else:
        safe_print("(none)")


def setup_logging(log_file=None, quiet=False):
    """Configure logging based on command line options."""
    log_format = '%(asctime)s - %(levelname)s - %(message)s'
    level = logging.WARNING if quiet else logging.INFO
    
    # Clear any existing handlers
    logging.getLogger().handlers = []
    
    # Configure console logging unless quiet
    if not quiet:
        console = logging.StreamHandler()
        console.setFormatter(logging.Formatter(log_format))
        logging.getLogger().addHandler(console)
    
    # Add file handler if log file specified
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(logging.Formatter(log_format))
        logging.getLogger().addHandler(file_handler)
    
    logging.getLogger().setLevel(level)

def _parse_args():
    p = argparse.ArgumentParser(description="Simple network intrusion detection report generator")
    p.add_argument("--data", help="Path to network CSV (default: ./data/network_traffic.csv relative to repo root)")
    p.add_argument("--output", help="Output directory (default: ./output relative to repo root)")
    p.add_argument("--quiet", action="store_true", help="Suppress console output (still logs warnings/errors)")
    p.add_argument("--log", help="Log file to write output to")
    return p.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    setup_logging(args.log, args.quiet)
    run(args.data, args.output)
