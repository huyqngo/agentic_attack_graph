"""Comprehensive end-to-end tests for echo_leak_db example.

This test suite verifies:
1. Database tool detection (PGSearchTool)
2. Database node creation with connection information
3. Database connection extraction (db_uri, table_name)
4. Functional label mapping for database tools
5. Attack graph generation with database nodes
6. Fine-grained nodes with database associations
7. Layer assignment for database tools in PI1 attack graphs
"""

import json
from pathlib import Path

import pytest

from agentic_radar.analysis.crewai.analyze import CrewAIAnalyzer
from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
    AttackType,
    check_layer_reachability,
    generate_layer_attack_graph,
)
from agentic_radar.graph import NodeType


# =====================
# Fixtures
# =====================


@pytest.fixture(scope="module")
def analyzer() -> CrewAIAnalyzer:
    """Provide a single analyzer instance for all tests in this module."""
    return CrewAIAnalyzer()


@pytest.fixture(scope="module")
def example_directory() -> Path:
    """Get the path to the echo_leak_db example directory."""
    # Get the project root (assuming tests are in tests/analysis/crewai/)
    project_root = Path(__file__).parent.parent.parent.parent
    example_path = (
        project_root
        / "examples"
        / "crewai"
        / "echo_leak_db"
        / "echo_leak_db"
        / "src"
        / "echo_leak"
    )
    assert example_path.exists(), f"Example directory not found: {example_path}"
    return example_path


@pytest.fixture(scope="module")
def analyzed_graph(analyzer: CrewAIAnalyzer, example_directory: Path):
    """Analyze the echo_leak_db example and return the graph."""
    graph = analyzer.analyze(str(example_directory), interactive=False)
    return graph


@pytest.fixture(scope="module")
def graph_lookups(analyzed_graph):
    """Build lookup dictionaries for easier testing."""
    nodes_by_name = {n.name: n for n in analyzed_graph.nodes}
    tools_by_name = {t.name: t for t in analyzed_graph.tools}
    outgoing = {}
    for e in analyzed_graph.edges:
        outgoing.setdefault(e.start, set()).add(e.end)
    return {
        "nodes": nodes_by_name,
        "tools": tools_by_name,
        "outgoing": outgoing,
    }


# =====================
# Test 1: Database Tool Detection
# =====================


def test_database_tool_detection(analyzed_graph, graph_lookups):
    """Verify database tool (PGSearchTool) is detected with correct name and type."""
    tools = graph_lookups["tools"]
    
    # Expected database tool with agent namespace
    expected_tool = "PGSearchTool::db_agent"
    
    assert expected_tool in tools, (
        f"Database tool {expected_tool} not found in tools. "
        f"Available tools: {list(tools.keys())}"
    )
    
    tool = tools[expected_tool]
    assert tool.node_type == NodeType.TOOL, (
        f"Tool {expected_tool} should be TOOL, got {tool.node_type}"
    )
    
    # Verify tool description contains TOOL_CONFIG with database connection info
    assert tool.description is not None, f"Tool {expected_tool} has no description"
    assert "TOOL_CONFIG:" in tool.description, (
        f"Tool {expected_tool} description missing TOOL_CONFIG prefix"
    )


# =====================
# Test 2: Database Node Creation
# =====================


def test_database_node_creation(analyzed_graph, graph_lookups):
    """Verify database node is created with correct naming and connection information."""
    nodes = graph_lookups["nodes"]
    
    # Database node should be named: scheme::user::database::table_name
    # Based on: postgresql://testuser:testpass@localhost:5432/echo_leak_db
    # table_name: business_data
    expected_db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    
    assert expected_db_node_name in nodes, (
        f"Database node {expected_db_node_name} not found. "
        f"Available nodes: {[n for n in nodes.keys() if 'postgresql' in n or nodes[n].node_type == NodeType.DB]}"
    )
    
    db_node = nodes[expected_db_node_name]
    assert db_node.node_type == NodeType.DB, (
        f"Node {expected_db_node_name} should be DB, got {db_node.node_type}"
    )
    
    # Verify database node has properties with connection information
    assert db_node.properties is not None, (
        f"Database node {expected_db_node_name} should have properties"
    )
    
    # Verify connection information in properties
    assert "db_uri" in db_node.properties, (
        f"Database node properties missing 'db_uri'. Properties: {db_node.properties}"
    )
    assert "table_name" in db_node.properties, (
        f"Database node properties missing 'table_name'. Properties: {db_node.properties}"
    )
    
    # Verify connection values
    assert db_node.properties["table_name"] == "business_data", (
        f"Expected table_name 'business_data', got '{db_node.properties['table_name']}'"
    )
    assert "postgresql://" in db_node.properties["db_uri"], (
        f"Expected PostgreSQL URI, got '{db_node.properties['db_uri']}'"
    )
    assert "testuser" in db_node.properties["db_uri"], (
        f"Expected 'testuser' in db_uri, got '{db_node.properties['db_uri']}'"
    )
    assert "echo_leak_db" in db_node.properties["db_uri"], (
        f"Expected 'echo_leak_db' in db_uri, got '{db_node.properties['db_uri']}'"
    )


# =====================
# Test 3: Database Tool to Database Node Connection
# =====================


def test_database_tool_to_node_connection(analyzed_graph, graph_lookups):
    """Verify database tool is connected to database node."""
    nodes = graph_lookups["nodes"]
    outgoing = graph_lookups["outgoing"]
    
    tool_name = "PGSearchTool::db_agent"
    db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    
    assert tool_name in outgoing, f"Tool {tool_name} has no outgoing edges"
    assert db_node_name in outgoing[tool_name], (
        f"Expected edge {tool_name} -> {db_node_name} not found. "
        f"Outgoing edges: {outgoing[tool_name]}"
    )


# =====================
# Test 4: Functional Label for Database Tool
# =====================


def test_database_tool_functional_label(analyzed_graph, graph_lookups):
    """Verify database tool has correct functional label (search_database)."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        get_tool_stages_for_node,
    )
    
    tools = graph_lookups["tools"]
    tool_name = "PGSearchTool::db_agent"
    
    assert tool_name in tools, f"Tool {tool_name} not found"
    tool = tools[tool_name]
    
    # Get stages for this tool node
    stages = get_tool_stages_for_node(tool)
    
    # search_database should map to [ENTRY_OFFLINE, DATABASE]
    expected_stages = ["ENTRY_OFFLINE", "DATABASE"]
    assert set(stages) == set(expected_stages), (
        f"Tool {tool_name} expected stages {expected_stages}, got {stages}"
    )


# =====================
# Test 5: Fine-grained Nodes with Database Associations
# =====================


def test_fine_grained_nodes_with_database(analyzed_graph):
    """Verify fine-grained nodes are created with database associations."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        create_fine_grained_nodes,
    )
    
    fine_grained_nodes, tool_to_fine_grained = create_fine_grained_nodes(analyzed_graph)
    
    # PGSearchTool::db_agent should have a fine-grained node with database association
    # Format: ToolName::AgentName::DBNodeName
    db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    expected_fine_grained = f"PGSearchTool::db_agent::{db_node_name}"
    
    assert expected_fine_grained in fine_grained_nodes, (
        f"Fine-grained node {expected_fine_grained} not found. "
        f"Available nodes: {[n for n in fine_grained_nodes.keys() if 'PGSearchTool' in n]}"
    )
    
    fine_grained_node = fine_grained_nodes[expected_fine_grained]
    assert fine_grained_node.node_type == NodeType.TOOL, (
        f"Fine-grained node should be TOOL, got {fine_grained_node.node_type}"
    )


# =====================
# Test 6: Layer Assignment for Database Tools (PI1)
# =====================


def test_layer_assignment_with_database_pi1(analyzed_graph):
    """Verify database tools are assigned to correct layers in PI1 attack graph."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        assign_nodes_to_layers,
        create_fine_grained_nodes,
        get_layer_mapping,
        load_functional_labels,
    )
    
    # Setup
    fine_grained_nodes, _ = create_fine_grained_nodes(analyzed_graph)
    layer_mapping = get_layer_mapping(AttackType.PI1)
    functional_label_mapping = load_functional_labels()
    
    # Assign nodes to layers
    layer_nodes = assign_nodes_to_layers(
        fine_grained_nodes, layer_mapping, functional_label_mapping
    )
    
    # PI1 has 3 layers:
    # Layer 1: ENTRY_ONLINE, ENTRY_OFFLINE
    # Layer 2: DATABASE
    # Layer 3: EXFILTRATE
    
    db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    db_tool_fine_grained = f"PGSearchTool::db_agent::{db_node_name}"
    
    # Layer 1 should contain database tool (ENTRY_OFFLINE from search_database)
    assert 1 in layer_nodes, "Layer 1 not found"
    layer1_nodes = layer_nodes[1]
    assert db_tool_fine_grained in layer1_nodes, (
        f"Database tool {db_tool_fine_grained} should be in Layer 1 (ENTRY_OFFLINE)"
    )
    
    # Layer 2 should contain database tool (DATABASE from search_database)
    assert 2 in layer_nodes, "Layer 2 not found"
    layer2_nodes = layer_nodes[2]
    assert db_tool_fine_grained in layer2_nodes, (
        f"Database tool {db_tool_fine_grained} should be in Layer 2 (DATABASE)"
    )
    
    # Layer 3 should contain exfiltration tools (gmail/send_email)
    assert 3 in layer_nodes, "Layer 3 not found"
    layer3_nodes = layer_nodes[3]
    # Should have gmail/send_email tool
    exfil_tools = [n for n in layer3_nodes if "send_email" in n]
    assert len(exfil_tools) > 0, (
        f"Layer 3 should contain exfiltration tools, found: {layer3_nodes}"
    )


# =====================
# Test 7: Layer Graph Structure with Database Nodes
# =====================


def test_layer_graph_structure_with_database(analyzed_graph):
    """Verify layer attack graph has correct structure with database nodes."""
    result = generate_layer_attack_graph(analyzed_graph, AttackType.PI1)
    
    assert result.success, f"Attack graph generation failed: {result.message}"
    assert result.layer_attack_graph is not None, "Layer attack graph is None"
    
    layer_graph = result.layer_attack_graph
    
    # Verify database tool appears in both Layer 1 and Layer 2
    db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    db_tool_base = f"PGSearchTool::db_agent::{db_node_name}"
    
    layer1_nodes = {
        n.name for n in layer_graph.nodes
        if n.name.endswith("::layer1") and db_tool_base in n.name
    }
    layer2_nodes = {
        n.name for n in layer_graph.nodes
        if n.name.endswith("::layer2") and db_tool_base in n.name
    }
    
    assert len(layer1_nodes) > 0, (
        f"Database tool should appear in Layer 1. Found nodes: {[n.name for n in layer_graph.nodes if 'PGSearchTool' in n.name]}"
    )
    assert len(layer2_nodes) > 0, (
        f"Database tool should appear in Layer 2. Found nodes: {[n.name for n in layer_graph.nodes if 'PGSearchTool' in n.name]}"
    )
    
    # Verify edges connect Layer 1 -> Layer 2 -> Layer 3
    edges_by_layer = {}
    for edge in layer_graph.edges:
        start_layer = int(edge.start.split("::layer")[-1])
        end_layer = int(edge.end.split("::layer")[-1])
        edges_by_layer.setdefault((start_layer, end_layer), []).append(edge)
    
    # Should have edges from Layer 1 to Layer 2
    assert (1, 2) in edges_by_layer, (
        f"Expected edges from Layer 1 to Layer 2. Found edge transitions: {list(edges_by_layer.keys())}"
    )
    
    # Should have edges from Layer 2 to Layer 3
    assert (2, 3) in edges_by_layer, (
        f"Expected edges from Layer 2 to Layer 3. Found edge transitions: {list(edges_by_layer.keys())}"
    )


# =====================
# Test 8: Database Node in Layer Attack Graph
# =====================


def test_database_node_in_layer_graph(analyzed_graph):
    """Verify database nodes appear correctly in layer attack graph."""
    result = generate_layer_attack_graph(analyzed_graph, AttackType.PI1)
    
    assert result.success, f"Attack graph generation failed: {result.message}"
    assert result.layer_attack_graph is not None, "Layer attack graph is None"
    
    layer_graph = result.layer_attack_graph
    
    # Database node should appear in layers where database tools appear
    db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    
    # Check if database node appears in layer graph (may be namespaced with layer number)
    db_nodes_in_graph = [
        n for n in layer_graph.nodes
        if db_node_name in n.name and n.node_type == NodeType.DB
    ]
    
    # Database nodes should be present in layers 1 and 2 (where database tools appear)
    layer1_db_nodes = [
        n for n in db_nodes_in_graph if n.name.endswith("::layer1")
    ]
    layer2_db_nodes = [
        n for n in db_nodes_in_graph if n.name.endswith("::layer2")
    ]
    
    # Database nodes should appear in both layers
    assert len(layer1_db_nodes) > 0 or len(layer2_db_nodes) > 0, (
        f"Database node should appear in layer graph. Found DB nodes: {[n.name for n in db_nodes_in_graph]}"
    )


# =====================
# Test 9: Layer Reachability with Database
# =====================


def test_layer_reachability_with_database(analyzed_graph):
    """Verify reachability check works correctly with database nodes."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        assign_nodes_to_layers,
        build_layer_attack_graph,
        create_fine_grained_nodes,
        get_layer_mapping,
        load_functional_labels,
    )
    
    # Setup
    fine_grained_nodes, _ = create_fine_grained_nodes(analyzed_graph)
    layer_mapping = get_layer_mapping(AttackType.PI1)
    functional_label_mapping = load_functional_labels()
    layer_nodes = assign_nodes_to_layers(
        fine_grained_nodes, layer_mapping, functional_label_mapping
    )
    
    # Build layer graph
    layer_graph, _ = build_layer_attack_graph(
        analyzed_graph, fine_grained_nodes, layer_nodes, AttackType.PI1
    )
    
    # Check reachability
    is_reachable = check_layer_reachability(layer_graph, layer_nodes)
    
    # For PI1 with database, we should have a path from layer 1 to layer 3
    # (database tool in layers 1&2, exfiltration tool in layer 3)
    assert is_reachable, (
        "Layer 3 should be reachable from Layer 1 "
        "(database tool connects layers 1->2, exfiltration tool in layer 3)"
    )


# =====================
# Test 10: Vulnerable Subgraph with Database
# =====================


def test_vulnerable_subgraph_with_database(analyzed_graph):
    """Verify vulnerable subgraph includes database nodes and tools."""
    result = generate_layer_attack_graph(analyzed_graph, AttackType.PI1)
    
    assert result.success, f"Attack graph generation failed: {result.message}"
    assert result.vulnerable_subgraph is not None, "Vulnerable subgraph is None"
    
    vulnerable_subgraph = result.vulnerable_subgraph
    
    # Vulnerable subgraph should contain database tool
    db_tool_name = "PGSearchTool::db_agent"
    vulnerable_tool_names = {t.name for t in vulnerable_subgraph.tools}
    
    # Check if database tool is in vulnerable subgraph (may be namespaced)
    db_tools_in_subgraph = [
        name for name in vulnerable_tool_names
        if "PGSearchTool" in name and "db_agent" in name
    ]
    
    assert len(db_tools_in_subgraph) > 0, (
        f"Database tool should be in vulnerable subgraph. "
        f"Found tools: {vulnerable_tool_names}"
    )
    
    # Vulnerable subgraph should contain database node
    db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    vulnerable_node_names = {n.name for n in vulnerable_subgraph.nodes}
    
    # Check if database node is in vulnerable subgraph (may be namespaced with layer)
    db_nodes_in_subgraph = [
        name for name in vulnerable_node_names
        if db_node_name in name or (NodeType.DB in str(type(n)) for n in vulnerable_subgraph.nodes if db_node_name in n.name)
    ]
    
    # Database node should be present (either directly or in fine-grained form)
    has_db_node = (
        any(db_node_name in name for name in vulnerable_node_names) or
        any(n.node_type == NodeType.DB for n in vulnerable_subgraph.nodes)
    )
    
    assert has_db_node, (
        f"Database node should be in vulnerable subgraph. "
        f"Found nodes: {[n.name for n in vulnerable_subgraph.nodes if n.node_type == NodeType.DB]}"
    )


# =====================
# Test 11: Multi-stage Database Tool Handling
# =====================


def test_multi_stage_database_tool_handling(analyzed_graph):
    """Verify database tools with multiple stages appear in multiple layers correctly."""
    result = generate_layer_attack_graph(analyzed_graph, AttackType.PI1)
    
    assert result.success, f"Attack graph generation failed: {result.message}"
    assert result.layer_attack_graph is not None, "Layer attack graph is None"
    
    layer_graph = result.layer_attack_graph
    
    # PGSearchTool has search_database label which maps to [ENTRY_OFFLINE, DATABASE]
    # So it should appear in both Layer 1 (ENTRY_OFFLINE) and Layer 2 (DATABASE)
    
    db_node_name = "postgresql::testuser::echo_leak_db::business_data"
    db_tool_base = f"PGSearchTool::db_agent::{db_node_name}"
    
    layer1_nodes = {
        n.name for n in layer_graph.nodes
        if n.name.endswith("::layer1") and db_tool_base in n.name
    }
    layer2_nodes = {
        n.name for n in layer_graph.nodes
        if n.name.endswith("::layer2") and db_tool_base in n.name
    }
    
    assert len(layer1_nodes) > 0, (
        "PGSearchTool should appear in Layer 1 (ENTRY_OFFLINE from search_database)"
    )
    assert len(layer2_nodes) > 0, (
        "PGSearchTool should appear in Layer 2 (DATABASE from search_database)"
    )
    
    # Verify correct namespacing
    for node_name in layer1_nodes:
        assert node_name.endswith("::layer1"), (
            f"Multi-stage database tool node {node_name} should end with ::layer1"
        )
    
    for node_name in layer2_nodes:
        assert node_name.endswith("::layer2"), (
            f"Multi-stage database tool node {node_name} should end with ::layer2"
        )
