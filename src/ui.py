import streamlit as st
import pandas as pd
from pathlib import Path
import tempfile
from datetime import datetime
import plotly.graph_objects as go
import networkx as nx
from io import BytesIO
import json
from intrusion_detection import run
from streamlit_plotly_events import plotly_events


st.set_page_config(page_title="Network Intrusion Detection", page_icon="🔍", layout="wide")

# Persistent state directory for storing node positions
STATE_DIR = Path.cwd() / "state"
STATE_DIR.mkdir(exist_ok=True)
POSITIONS_FILE = STATE_DIR / "node_positions.json"

# Initialize dark theme flag in session state (button-based toggle will control it)
if 'dark_theme' not in st.session_state:
    st.session_state.dark_theme = False

# Apply CSS theme when dark mode is on
def _apply_dark_css():
    st.markdown("""
        <style>
        /* Dark theme overrides */
        body, .stApp, .block-container, .main, .streamlit-expanderHeader, .css-1y4p8pa { 
            background-color: #121212 !important;
            color: #e6e6e6 !important;
        }
        .stButton>button, .stDownloadButton>button {
            background-color: #222 !important;
            color: #fff !important;
            border-color: #444 !important;
        }
        .stTextInput>div>input, textarea, .stSelectbox>div {
            background-color: #1f1f1f !important;
            color: #e6e6e6 !important;
            border-color: #333 !important;
        }
        /* DataFrame/table styling */
        .stDataFrame, .stDataFrame table, .stDataFrame thead, .stDataFrame tbody, .stDataFrame thead th, .stDataFrame tbody td {
            background-color: #121212 !important;
            color: #e6e6e6 !important;
            border-color: #222 !important;
        }
        .stDataFrame thead th, .stDataFrame tbody td {
            background-color: #121212 !important;
            color: #e6e6e6 !important;
        }
        .stDataFrame tbody tr:nth-child(even) td { background-color: #141414 !important; }
        .stDataFrame tbody tr td { border-color: #222 !important; }

        /* Sidebar targets */
        [data-testid="stSidebar"] {
            background-color: #121212 !important;
            color: #e6e6e6 !important;
        }
        [data-testid="stSidebar"] * {
            background-color: transparent !important;
            color: #e6e6e6 !important;
        }

        /* File uploader, inputs and buttons */
        .stFileUploader, .stFileUploader * {
            background-color: #1b1b1b !important;
            color: #e6e6e6 !important;
            border-color: #333 !important;
        }
        input[type="file"] {
            background-color: #1f1f1f !important;
            color: #e6e6e6 !important;
            border-color: #333 !important;
        }
        .stTextInput>div>input, .stNumberInput>div>input, textarea, select, .stTextInput input {
            background-color: #1f1f1f !important;
            color: #e6e6e6 !important;
            border: 1px solid #333 !important;
        }
        /* Buttons (including download/export) - always dark, not only on hover */
        .stButton>button, .stDownloadButton>button, .stDownloadButton, .stButton {
            background-color: #222 !important;
            color: #fff !important;
            border-color: #444 !important;
            box-shadow: none !important;
        }
        /* Disabled buttons/controls */
        .stButton>button[disabled], .stDownloadButton>button[disabled], .stDownloadButton[disabled] {
            background-color: #2a2a2a !important;
            color: #7f7f7f !important;
            border-color: #333 !important;
        }
        /* File uploader inner box and drop area */
        .css-1v3fvcr, .css-1d391kg, .css-1n8g0b6, .css-1n8g0b6 * {
            background-color: #1b1b1b !important;
            color: #e6e6e6 !important;
            border-color: #333 !important;
        }
        /* Top header / toolbar / page background */
        header, [data-testid="stHeader"], [data-testid="stToolbar"],
        [data-testid="stAppViewContainer"], .css-18e3th9, .css-1v0mbdj, .css-1lcbmhc {
            background-color: #0f0f0f !important;
            color: #e6e6e6 !important;
        }
        /* Title / page header stripe */
        .css-1d391kg, .css-1v3fvcr, .css-15tx938 {
            background-color: #0f0f0f !important;
            color: #e6e6e6 !important;
        }
        /* Specific Streamlit-emotion output directory text (versioned class) */
        .st-emotion-cache-3qzj0x p, .st-emotion-cache-3qzj0x {
            color: #ffffff !important;
        }
        /* Analysis results container (versioned class from your runtime) */
        .gdg-s1dgczr6, .gdg-s1dgczr6 * {
            background-color: #121212 !important;
            color: #e6e6e6 !important;
            border-color: #222 !important;
        }
        /* Export Network button specific runtime classes */
        .st-emotion-cache-5qfegl, .st-emotion-cache-5qfegl.e8vg11g2, .e8vg11g2, .st-emotion-cache-5qfegl * {
            background-color: #222 !important;
            color: #ffffff !important;
            border-color: #444 !important;
        }
        /* Force table and analysis text to be visible in dark mode */
        .stDataFrame table td, .stDataFrame table th, .stDataFrame * {
            color: #ffffff !important;
            background-color: #121212 !important;
            border-color: #222 !important;
        }
        /* Generic text elements used by Streamlit outputs */
        .stMarkdown, .stMarkdown p, .stText, .stText p, .streamlit-expanderHeader, .stExpander, .stExpander * {
            color: #e6e6e6 !important;
        }
        /* Ensure messages and info/warning text are readable */
        .stInfo, .stWarning, .stSuccess, .stError, .stException, .stAlert, [data-testid="stMessage"] {
            color: #e6e6e6 !important;
            background-color: #141414 !important;
            border-color: #222 !important;
        }
        /* Additional guard for runtime-generated analysis classes */
        .gdg-s1dgczr6 p, .gdg-s1dgczr6 td, .gdg-s1dgczr6 * {
            color: #e6e6e6 !important;
        }
        </style>
    """, unsafe_allow_html=True)

# Do not apply dark CSS here; apply after sidebar so the user's toggle takes effect immediately


def create_network_graph(df: pd.DataFrame, flagged_nodes=None, dark_theme=False, highlight_nodes=None) -> go.Figure:
    """Create an interactive Plotly network graph from DataFrame."""
    # Theme colors with transitions
    if dark_theme:
        bg_color = "#1f1f1f"
        text_color = "#ffffff"
        edge_color = "#666666"
        normal_node_color = "#2d5d7c"  # darker blue
        flagged_node_color = "#8b0000"  # darker red
        highlight_color = "#00ff00"  # bright green for searched nodes
    else:
        bg_color = "white"
        text_color = "black"
        edge_color = "#888888"
        normal_node_color = "lightblue"
        flagged_node_color = "red"
        highlight_color = "#32cd32"  # lime green for searched nodes
    
    # Animation settings for theme transition
    transition_duration = 400  # ms

    # Create networkx graph
    G = nx.DiGraph()
    for _, row in df.iterrows():
        G.add_edge(row["Source"], row["Destination"])
    
    # Calculate node metrics
    degree = dict(G.degree())
    in_degree = dict(G.in_degree())
    out_degree = dict(G.out_degree())
    between_cent = nx.betweenness_centrality(G)
    close_cent = nx.closeness_centrality(G)
    
    # Use saved positions or calculate new layout
    # session_state.node_positions is stored as a serializable dict {node: [x,y]}
    if st.session_state.get('node_positions'):
        try:
            saved = st.session_state.node_positions
            # compute a layout then override coordinates for nodes we have saved positions for
            computed = nx.spring_layout(G, k=1, iterations=50)
            for n in computed:
                if str(n) in saved:
                    sx, sy = saved[str(n)]
                    computed[n] = (float(sx), float(sy))
            pos = computed
        except Exception:
            pos = nx.spring_layout(G, k=1, iterations=50)
    else:
        pos = nx.spring_layout(G, k=1, iterations=50)

    # Persist positions to session state and disk in a serializable form
    try:
        pos_serializable = {str(n): [float(pos[n][0]), float(pos[n][1])] for n in G.nodes()}
        st.session_state.node_positions = pos_serializable
        try:
            POSITIONS_FILE.write_text(json.dumps(pos_serializable))
        except Exception:
            # fail silently on disk write errors
            pass
    except Exception:
        # if something goes wrong, don't crash the UI
        pass
    
    # Extract node coordinates and stats
    node_x = []
    node_y = []
    node_text = []
    node_color = []
    for node in G.nodes():
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)
        
        # Detailed node statistics for hover/click
        stats = f"Node: {node}<br>" + \
                f"Total Connections: {degree[node]}<br>" + \
                f"Incoming: {in_degree[node]}<br>" + \
                f"Outgoing: {out_degree[node]}<br>" + \
                f"Betweenness: {between_cent[node]:.3f}<br>" + \
                f"Closeness: {close_cent[node]:.3f}"
        
        # Determine node color and size based on flags and search
        is_flagged = flagged_nodes is not None and node in flagged_nodes["Node"].values
        
        # Handle regex vs exact search
        is_highlighted = False
        if highlight_nodes is not None:
            if st.session_state.use_regex:
                import re
                is_highlighted = any(re.search(term, str(node), re.IGNORECASE) for term in highlight_nodes)
            else:
                is_highlighted = any(term.lower() in str(node).lower() for term in highlight_nodes)
        
        if is_highlighted:
            node_color.append(highlight_color)
            stats += "<br>🔍 Matches Search"
        elif is_flagged:
            node_color.append(flagged_node_color)
            stats += "<br>⚠️ Flagged as Suspicious"
        else:
            node_color.append(normal_node_color)
        
        node_text.append(stats)
        
        # Store node data for export
        node_data = {
            "Node": node,
            "Total Connections": degree[node],
            "Incoming": in_degree[node],
            "Outgoing": out_degree[node],
            "Betweenness": f"{between_cent[node]:.3f}",
            "Closeness": f"{close_cent[node]:.3f}",
            "Status": "Suspicious" if is_flagged else "Normal"
        }
    
    # Create edges (with arrows)
    edge_x = []
    edge_y = []
    for edge in G.edges():
        x0, y0 = pos[edge[0]]
        x1, y1 = pos[edge[1]]
        # Add main line
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])
        
        # Add arrow (small triangle near target)
        arrow_length = 0.03
        dx = x1 - x0
        dy = y1 - y0
        norm = (dx**2 + dy**2)**0.5
        if norm > 0:
            dx, dy = dx/norm, dy/norm
            # Arrow tip position (slightly before target)
            tx = x1 - arrow_length*dx
            ty = y1 - arrow_length*dy
            # Arrow width
            ax = -dy * arrow_length/2
            ay = dx * arrow_length/2
            # Add arrow triangle
            edge_x.extend([tx + ax, x1, tx - ax, tx + ax, None])
            edge_y.extend([ty + ay, y1, ty - ay, ty + ay, None])

    # Create figure
    fig = go.Figure()
    
    # Add edges
    fig.add_trace(go.Scatter(
        x=edge_x, y=edge_y,
        line=dict(width=0.5, color=edge_color),
        hoverinfo="none",
        mode="lines",
        showlegend=False
    ))
    
    # Add nodes
    # choose a sensible line color for markers depending on theme
    marker_line_color = "#222222" if dark_theme else "white"
    fig.add_trace(go.Scatter(
        x=node_x, y=node_y,
        mode="markers",
        hoverinfo="text",
        hovertext=node_text,
        marker=dict(
            size=20,
            color=node_color,
            line_width=2,
            line_color=marker_line_color
        ),
        showlegend=False,
        customdata=node_text,  # one entry per point
    ))
    
    # Update layout with theme support and animations
    fig.update_layout(
        title=dict(
            text="Network Communication Graph<br><sup>🔍 Click nodes for details | ✋ Drag to rearrange</sup>",
            font=dict(color=text_color)
        ),
        showlegend=False,
        hovermode="closest",
        margin=dict(b=0, l=0, r=0, t=60),
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        plot_bgcolor=bg_color,
        paper_bgcolor=bg_color,
        # Use Plotly's built-in templates to help enforce theme colors
        template=("plotly_dark" if dark_theme else "plotly"),
        # 'pan' is the appropriate dragmode for panning the view (Plotly does not support 'drag')
        dragmode="pan",
        clickmode="event+select",
        transition={
            'duration': transition_duration,
            'easing': 'cubic-in-out'
        },
        # Theme transition for traces
        updatemenus=[{
            'buttons': [],
            'showactive': False,
            'type': 'buttons'
        }]
    )
    
    return fig


st.title("Network Intrusion Detection — Interactive UI")

# Ensure uploads directory exists
uploads_dir = Path.cwd() / "uploads"
uploads_dir.mkdir(exist_ok=True)

# Sidebar settings
with st.sidebar:
    st.header("Settings")

    # Dark mode toggle (checkbox switch)
    dark_toggle = st.checkbox("Dark Mode", value=st.session_state.get('dark_theme', False), help="Toggle dark mode on/off")
    st.session_state.dark_theme = bool(dark_toggle)

    st.markdown("---")
    # Uploads management
    st.subheader("Uploads Management")
    uploaded_files = list(uploads_dir.glob("*.csv"))
    if uploaded_files:
        if st.button("🗑️ Clear All Uploads"):
            for f in uploaded_files:
                try:
                    f.unlink()
                except Exception as e:
                    st.error(f"Error deleting {f.name}: {e}")
            st.success("All uploads cleared!")
        st.info(f"Upload storage: {len(uploaded_files)} files")
    else:
        st.info("Upload storage: empty")

    st.markdown("---")
    # Positions controls
    st.subheader("Node Positions")
    if st.button("Reset Saved Positions"):
        st.session_state.node_positions = None
        if POSITIONS_FILE.exists():
            try:
                POSITIONS_FILE.unlink()
            except Exception:
                pass
        st.success("Saved node positions cleared")
        st.experimental_rerun()

# Initialize session state
if 'selected_node' not in st.session_state:
    st.session_state.selected_node = None
if 'search_terms' not in st.session_state:
    st.session_state.search_terms = []
if 'node_stats' not in st.session_state:
    st.session_state.node_stats = None
if 'node_positions' not in st.session_state:
    # attempt to load persisted positions from disk
    if POSITIONS_FILE.exists():
        try:
            data = json.loads(POSITIONS_FILE.read_text())
            st.session_state.node_positions = data
        except Exception:
            st.session_state.node_positions = None
    else:
        st.session_state.node_positions = None
if 'use_regex' not in st.session_state:
    st.session_state.use_regex = False

# Add search controls to sidebar (re-open sidebar)
with st.sidebar:
    st.subheader("🔍 Search Nodes")
    search_input = st.text_input("Search nodes (comma-separated terms)", 
                            help="Enter search terms separated by commas. Example: 192.168, .1.100")
    st.session_state.use_regex = st.checkbox("Use Regex Search", 
                                           value=st.session_state.use_regex,
                                           help="Enable regex pattern matching (e.g. '192\\.168\\..+')")
    if search_input:
        st.session_state.search_terms = [term.strip() for term in search_input.split(",") if term.strip()]
    else:
        st.session_state.search_terms = []
    
    if st.session_state.search_terms:
        if st.button("Clear Search"):
            st.session_state.search_terms = []
            st.experimental_rerun()

# Apply dark-mode CSS after sidebar controls so the user's toggle takes effect immediately
if st.session_state.get('dark_theme'):
    _apply_dark_css()

# Main tabs (placed after sidebar definition)
tabs = st.tabs(["Upload & Analyze", "Demo (one-click)", "About"])

with tabs[0]:
    st.header("Upload & Analyze")
    
    col1, col2 = st.columns([2, 1])
    with col1:
        uploaded_file = st.file_uploader("Upload network traffic CSV", type=["csv"])
    with col2:
        out_dir_input = st.text_input("Output directory", value=str(Path.cwd() / "output"))
        out_dir = Path(out_dir_input)
        if not out_dir.exists():
            if st.button("Create output directory"):
                out_dir.mkdir(parents=True, exist_ok=True)
                st.success(f"Created {out_dir}")

    if uploaded_file:
        # Create timestamped filename and save uploaded file
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        saved_csv = uploads_dir / f"traffic_{timestamp}.csv"
        saved_csv.write_bytes(uploaded_file.getvalue())
        st.info(f"Saved upload as: {saved_csv.name}")
        
        # Create progress container
        progress_container = st.empty()
        with st.spinner("Processing network data..."):
            progress_container.info("Loading data...")
            df = pd.read_csv(saved_csv)
            
            progress_container.info("Running analysis...")
            # run analysis writing outputs to persistent out_dir
            run(saved_csv, out_dir)
            
            progress_container.info("Generating visualization...")
            # show interactive plotly graph
            flag_csv = out_dir / "flagged_nodes.csv"
            try:
                flagged = pd.read_csv(flag_csv) if flag_csv.exists() else None
                fig = create_network_graph(
                    df, 
                    flagged, 
                    st.session_state.dark_theme,
                    highlight_nodes=st.session_state.search_terms
                )
                
                # Display graph and handle clicks
                # Use plotly_events to capture click events
                events = plotly_events(fig, click_event=True, hover_event=False)
                if events:
                    # grab first click
                    pt = events[0]
                    # Plotly events give x/y and pointNumber; use text from hovertext if present
                    if 'customdata' in pt and pt['customdata']:
                        st.session_state.selected_node = pt['customdata'][0]
                
                # Show selected node details
                if st.session_state.selected_node:
                    with st.expander("📊 Selected Node Details", expanded=True):
                        st.markdown(st.session_state.selected_node.replace("<br>", "\n"))
                        
                        # Create CSV string for node stats
                        if st.session_state.node_stats:
                            stats_df = pd.DataFrame([st.session_state.node_stats])
                            csv = stats_df.to_csv(index=False)
                            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                            node_name = st.session_state.node_stats["Node"]
                            
                            col1, col2 = st.columns(2)
                            with col1:
                                if st.button("Clear Selection"):
                                    st.session_state.selected_node = None
                                    st.session_state.node_stats = None
                                    st.experimental_rerun()
                            with col2:
                                st.download_button(
                                    "📥 Download Node Stats",
                                    csv,
                                    file_name=f"node_stats_{node_name}_{timestamp}.csv",
                                    mime="text/csv",
                                    help="Download detailed statistics for this node as CSV"
                                )
                
            except Exception as e:
                st.warning(f"Could not render interactive graph: {e}")
            
            progress_container.empty()
            
            # Results section
            st.subheader("Analysis Results")
            if flag_csv.exists():
                flagged = pd.read_csv(flag_csv)
                st.dataframe(
                    flagged.style.format({
                        "Suspicion Score": "{:.3f}"
                    })
                )
                
                # Downloads column
                col1, col2 = st.columns(2)
                with col1:
                    with open(flag_csv, "rb") as f:
                        st.download_button(
                            "📥 Download Flagged Nodes (CSV)",
                            f,
                            file_name=f"flagged_nodes_{timestamp}.csv"
                        )
                
                report_pdf = out_dir / "report.pdf"
                if report_pdf.exists():
                    with col2:
                        with open(report_pdf, "rb") as f:
                            st.download_button(
                                "📄 Download Full Report (PDF)",
                                f,
                                file_name=f"network_analysis_{timestamp}.pdf"
                            )
                
                # Network export option
                st.subheader("Export Network")
                # Build a fresh graph and compute metrics for export (don't rely on local vars from create_network_graph)
                G_export = nx.DiGraph()
                for _, r in df.iterrows():
                    G_export.add_edge(r["Source"], r["Destination"])

                degree_e = dict(G_export.degree())
                in_degree_e = dict(G_export.in_degree())
                out_degree_e = dict(G_export.out_degree())
                between_cent_e = nx.betweenness_centrality(G_export)
                close_cent_e = nx.closeness_centrality(G_export)

                pos_e = st.session_state.node_positions if st.session_state.node_positions else nx.spring_layout(G_export, k=1, iterations=50)

                network_data = {
                    "nodes": [
                        {
                            "id": node,
                            "position": {"x": float(pos_e[node][0]), "y": float(pos_e[node][1])},
                            "stats": {
                                "degree": degree_e.get(node, 0),
                                "in_degree": in_degree_e.get(node, 0),
                                "out_degree": out_degree_e.get(node, 0),
                                "betweenness": float(between_cent_e.get(node, 0.0)),
                                "closeness": float(close_cent_e.get(node, 0.0)),
                                "flagged": bool(node in flagged["Node"].values) if flagged is not None else False
                            }
                        }
                        for node in G_export.nodes()
                    ],
                    "edges": [{"source": s, "target": t} for s, t in G_export.edges()]
                }
                network_json = json.dumps(network_data, indent=2)
                st.download_button(
                    "💾 Export Network as JSON",
                    network_json,
                    file_name=f"network_export_{timestamp}.json",
                    mime="application/json",
                    help="Download complete network data including node positions and metrics"
                )
            else:
                st.info("No suspicious nodes detected")

with tabs[1]:
    st.header("Demo")
    st.markdown("Run a one-click demo using the included sample dataset.")
    if st.button("Run Demo"):
        sample = Path(__file__).parent.parent / "tests" / "data" / "sample.csv"
        out_demo = Path.cwd() / "demo_output"
        out_demo.mkdir(parents=True, exist_ok=True)
        
        progress = st.empty()
        with st.spinner("Running demo..."):
            progress.info("Loading sample data...")
            df = pd.read_csv(sample)
            
            progress.info("Running analysis...")
            run(sample, out_demo)
            
            progress.info("Generating visualization...")
            # Render interactive Plotly graph
            flag_csv = out_demo / "flagged_nodes.csv"
            flagged = pd.read_csv(flag_csv) if flag_csv.exists() else None
            fig = create_network_graph(df, flagged, st.session_state.dark_theme)
            progress.empty()
            
            # Display graph and handle clicks
            events = plotly_events(fig, click_event=True, hover_event=False)
            if events:
                pt = events[0]
                if 'customdata' in pt and pt['customdata']:
                    st.session_state.selected_node = pt['customdata'][0]
            
            # Show selected node details
            if st.session_state.selected_node:
                with st.expander("📊 Selected Node Details", expanded=True):
                    st.markdown(st.session_state.selected_node.replace("<br>", "\n"))
                    if st.button("Clear Selection"):
                        st.session_state.selected_node = None
                        st.experimental_rerun()
            
            # Show results
            st.subheader("Analysis Results")
            if flag_csv.exists():
                flagged = pd.read_csv(flag_csv)
                st.dataframe(
                    flagged.style.format({
                        "Suspicion Score": "{:.3f}"
                    })
                )
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                
                col1, col2 = st.columns(2)
                with col1:
                    with open(flag_csv, "rb") as f:
                        st.download_button(
                            "📥 Download Flagged Nodes (CSV)",
                            f,
                            file_name=f"demo_flagged_{timestamp}.csv"
                        )
                
                report_pdf = out_demo / "report.pdf"
                if report_pdf.exists():
                    with col2:
                        with open(report_pdf, "rb") as f:
                            st.download_button(
                                "📄 Download Demo Report (PDF)",
                                f,
                                file_name=f"demo_report_{timestamp}.pdf"
                            )

with tabs[2]:
    st.header("About & Usage")
    st.markdown("""
    Upload a CSV with `Source,Destination` columns. Pick (or create) an output directory where the report and graph will persist.

    The Demo tab runs the included `tests/data/sample.csv` and writes outputs to `demo_output/` in the repo root.
    """)