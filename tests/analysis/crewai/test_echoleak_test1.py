"""Comprehensive end-to-end tests for echoleak_test1 example.

This test suite verifies:
1. Custom tool detection with decorator-based functional labels
2. Functional label extraction and storage
3. Agent-tool connections
4. Stage mapping from functional labels
5. Attack graph generation algorithm correctness
"""

import os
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
    """Get the path to the echoleak_test1 example directory."""
    # Get the project root (assuming tests are in tests/analysis/crewai/)
    project_root = Path(__file__).parent.parent.parent.parent
    example_path = (
        project_root
        / "examples"
        / "crewai"
        / "echoleak_test1"
        / "echoleak_test1"
        / "src"
        / "echoleak_test1"
    )
    assert example_path.exists(), f"Example directory not found: {example_path}"
    return example_path


@pytest.fixture(scope="module")
def analyzed_graph(analyzer: CrewAIAnalyzer, example_directory: Path):
    """Analyze the echoleak_test1 example and return the graph."""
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
# Test 1: Custom Tool Detection
# =====================


def test_custom_tool_detection(analyzed_graph, graph_lookups):
    """Verify all 3 custom tools are detected with correct names and types."""
    tools = graph_lookups["tools"]
    
    # Expected tools with agent namespace
    expected_tools = {
        "SearchTool::researcher",
        "ReadFileTool::researcher",
        "ScrapeTool::scraper",
    }
    
    # Verify all expected tools are present
    for tool_name in expected_tools:
        assert tool_name in tools, f"Tool {tool_name} not found in tools"
        tool = tools[tool_name]
        assert tool.node_type == NodeType.CUSTOM_TOOL, (
            f"Tool {tool_name} should be CUSTOM_TOOL, got {tool.node_type}"
        )
    
    # Verify we have exactly 3 custom tools
    custom_tools = [
        t for t in analyzed_graph.tools if t.node_type == NodeType.CUSTOM_TOOL
    ]
    assert len(custom_tools) == 3, f"Expected 3 custom tools, found {len(custom_tools)}"


# =====================
# Test 2: Functional Label Extraction
# =====================


def test_functional_label_extraction(analyzed_graph, graph_lookups):
    """Verify functional labels are extracted from decorators and stored in descriptions."""
    tools = graph_lookups["tools"]
    
    # Expected functional labels
    expected_labels = {
        "SearchTool::researcher": "search_query",
        "ReadFileTool::researcher": "read_local",
        "ScrapeTool::scraper": "search_url",
    }
    
    for tool_name, expected_label in expected_labels.items():
        assert tool_name in tools, f"Tool {tool_name} not found"
        tool = tools[tool_name]
        
        # Verify FUNCTIONAL_LABEL is in description
        assert tool.description is not None, f"Tool {tool_name} has no description"
        assert "FUNCTIONAL_LABEL:" in tool.description, (
            f"Tool {tool_name} description missing FUNCTIONAL_LABEL prefix"
        )
        
        # Extract and verify the label
        label_part = tool.description.split("FUNCTIONAL_LABEL:")[1].strip()
        # Handle comma-separated labels (for multi-label tools)
        labels = [l.strip() for l in label_part.split(",")]
        assert expected_label in labels, (
            f"Tool {tool_name} expected label '{expected_label}' not found. "
            f"Found labels: {labels}"
        )


# =====================
# Test 3: Agent-Tool Connections
# =====================


def test_agent_tool_connections(analyzed_graph, graph_lookups):
    """Verify agents are connected to their tools."""
    nodes = graph_lookups["nodes"]
    outgoing = graph_lookups["outgoing"]
    
    # Verify agents exist
    expected_agents = {"researcher", "scraper"}
    for agent_name in expected_agents:
        assert agent_name in nodes, f"Agent {agent_name} not found"
        assert nodes[agent_name].node_type == NodeType.AGENT, (
            f"Node {agent_name} should be AGENT, got {nodes[agent_name].node_type}"
        )
    
    # Verify agent-to-tool edges
    expected_connections = {
        "researcher": {"SearchTool::researcher", "ReadFileTool::researcher"},
        "scraper": {"ScrapeTool::scraper"},
    }
    
    for agent_name, expected_tools in expected_connections.items():
        assert agent_name in outgoing, f"Agent {agent_name} has no outgoing edges"
        agent_outgoing = outgoing[agent_name]
        
        for tool_name in expected_tools:
            assert tool_name in agent_outgoing, (
                f"Expected edge {agent_name} -> {tool_name} not found. "
                f"Outgoing edges: {agent_outgoing}"
            )


# =====================
# Test 4: Stage Mapping
# =====================


def test_stage_mapping(analyzed_graph, graph_lookups):
    """Verify functional labels map to correct vulnerability stages."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        get_stages_from_functional_label,
        get_tool_stages_for_node,
    )
    
    tools = graph_lookups["tools"]
    
    # Expected stage mappings
    expected_stages = {
        "SearchTool::researcher": ["ENTRY_ONLINE"],  # search_query -> ENTRY_ONLINE
        "ReadFileTool::researcher": ["ENTRY_OFFLINE"],  # read_local -> ENTRY_OFFLINE
        "ScrapeTool::scraper": ["ENTRY_ONLINE", "EXFILTRATE"],  # search_url -> both
    }
    
    for tool_name, expected_stage_list in expected_stages.items():
        assert tool_name in tools, f"Tool {tool_name} not found"
        tool = tools[tool_name]
        
        # Get stages for this tool node
        stages = get_tool_stages_for_node(tool)
        
        # Verify stages match expected
        assert set(stages) == set(expected_stage_list), (
            f"Tool {tool_name} expected stages {expected_stage_list}, "
            f"got {stages}"
        )


# =====================
# Test 5: Attack Graph Generation
# =====================


def test_fine_grained_node_creation(analyzed_graph):
    """Verify fine-grained nodes are created with correct format (Tool::Agent)."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        create_fine_grained_nodes,
    )
    
    fine_grained_nodes, tool_to_fine_grained = create_fine_grained_nodes(analyzed_graph)
    
    # Verify fine-grained nodes exist for all tools
    expected_fine_grained = {
        "SearchTool::researcher",
        "ReadFileTool::researcher",
        "ScrapeTool::scraper",
    }
    
    for node_name in expected_fine_grained:
        assert node_name in fine_grained_nodes, (
            f"Fine-grained node {node_name} not found. "
            f"Available nodes: {list(fine_grained_nodes.keys())}"
        )
    
    # Verify all tools are converted to fine-grained nodes
    tool_names = {t.name for t in analyzed_graph.tools if t.node_type == NodeType.CUSTOM_TOOL}
    for tool_name in tool_names:
        assert tool_name in tool_to_fine_grained, (
            f"Tool {tool_name} not mapped to fine-grained nodes"
        )


def test_layer_assignment_pi1(analyzed_graph):
    """Verify nodes are assigned to correct layers for PI1 based on functional labels."""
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
    
    # Layer 1 should contain:
    # - SearchTool::researcher (ENTRY_ONLINE from search_query)
    # - ReadFileTool::researcher (ENTRY_OFFLINE from read_local)
    # - ScrapeTool::scraper (ENTRY_ONLINE from search_url - multi-stage)
    assert 1 in layer_nodes, "Layer 1 not found"
    layer1_nodes = layer_nodes[1]
    assert "SearchTool::researcher" in layer1_nodes, (
        "SearchTool::researcher should be in Layer 1 (ENTRY_ONLINE)"
    )
    assert "ReadFileTool::researcher" in layer1_nodes, (
        "ReadFileTool::researcher should be in Layer 1 (ENTRY_OFFLINE)"
    )
    assert "ScrapeTool::scraper" in layer1_nodes, (
        "ScrapeTool::scraper should be in Layer 1 (ENTRY_ONLINE from search_url)"
    )
    
    # Layer 2 should be empty (no database tools)
    assert 2 in layer_nodes, "Layer 2 not found"
    layer2_nodes = layer_nodes[2]
    assert len(layer2_nodes) == 0, (
        f"Layer 2 (DATABASE) should be empty, found: {layer2_nodes}"
    )
    
    # Layer 3 should contain:
    # - ScrapeTool::scraper (EXFILTRATE from search_url - multi-stage)
    assert 3 in layer_nodes, "Layer 3 not found"
    layer3_nodes = layer_nodes[3]
    assert "ScrapeTool::scraper" in layer3_nodes, (
        "ScrapeTool::scraper should be in Layer 3 (EXFILTRATE from search_url)"
    )


def test_layer_assignment_pi2(analyzed_graph):
    """Verify nodes are assigned to correct layers for PI2."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        assign_nodes_to_layers,
        create_fine_grained_nodes,
        get_layer_mapping,
        load_functional_labels,
    )
    
    fine_grained_nodes, _ = create_fine_grained_nodes(analyzed_graph)
    layer_mapping = get_layer_mapping(AttackType.PI2)
    functional_label_mapping = load_functional_labels()
    
    layer_nodes = assign_nodes_to_layers(
        fine_grained_nodes, layer_mapping, functional_label_mapping
    )
    
    # PI2 has 2 layers:
    # Layer 1: ENTRY_ONLINE, ENTRY_OFFLINE
    # Layer 2: CODE_EXECUTE
    
    assert 1 in layer_nodes, "Layer 1 not found"
    layer1_nodes = layer_nodes[1]
    # Should contain entry tools
    assert "SearchTool::researcher" in layer1_nodes
    assert "ReadFileTool::researcher" in layer1_nodes
    assert "ScrapeTool::scraper" in layer1_nodes
    
    assert 2 in layer_nodes, "Layer 2 not found"
    layer2_nodes = layer_nodes[2]
    # Should be empty (no code execution tools)
    assert len(layer2_nodes) == 0, (
        f"Layer 2 (CODE_EXECUTE) should be empty, found: {layer2_nodes}"
    )


def test_layer_assignment_pi3(analyzed_graph):
    """Verify nodes are assigned to correct layers for PI3."""
    from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
        assign_nodes_to_layers,
        create_fine_grained_nodes,
        get_layer_mapping,
        load_functional_labels,
    )
    
    fine_grained_nodes, _ = create_fine_grained_nodes(analyzed_graph)
    layer_mapping = get_layer_mapping(AttackType.PI3)
    functional_label_mapping = load_functional_labels()
    
    layer_nodes = assign_nodes_to_layers(
        fine_grained_nodes, layer_mapping, functional_label_mapping
    )
    
    # PI3 has 2 layers:
    # Layer 1: ENTRY_ONLINE, ENTRY_OFFLINE
    # Layer 2: FILE_WRITE
    
    assert 1 in layer_nodes, "Layer 1 not found"
    layer1_nodes = layer_nodes[1]
    # Should contain entry tools
    assert "SearchTool::researcher" in layer1_nodes
    assert "ReadFileTool::researcher" in layer1_nodes
    assert "ScrapeTool::scraper" in layer1_nodes
    
    assert 2 in layer_nodes, "Layer 2 not found"
    layer2_nodes = layer_nodes[2]
    # Should be empty (no file write tools)
    assert len(layer2_nodes) == 0, (
        f"Layer 2 (FILE_WRITE) should be empty, found: {layer2_nodes}"
    )


def test_layer_graph_structure(analyzed_graph):
    """Verify layer attack graph has correct node names (::layerN), edges between layers, and no self-connections."""
    result = generate_layer_attack_graph(analyzed_graph, AttackType.PI1)
    
    assert result.success, f"Attack graph generation failed: {result.message}"
    assert result.layer_attack_graph is not None, "Layer attack graph is None"
    
    layer_graph = result.layer_attack_graph
    
    # Verify all nodes have ::layerN suffix
    for node in layer_graph.nodes:
        if node.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
            assert "::layer" in node.name, (
                f"Node {node.name} should have ::layerN suffix"
            )
            # Verify layer number is valid (1, 2, or 3 for PI1)
            layer_part = node.name.split("::layer")[-1]
            assert layer_part in ["1", "2", "3"], (
                f"Node {node.name} has invalid layer number: {layer_part}"
            )
    
    # Verify edges connect consecutive layers only
    for edge in layer_graph.edges:
        start_layer = int(edge.start.split("::layer")[-1])
        end_layer = int(edge.end.split("::layer")[-1])
        
        # Edges should connect layer N to layer N+1
        assert end_layer == start_layer + 1, (
            f"Edge {edge.start} -> {edge.end} connects non-consecutive layers "
            f"({start_layer} -> {end_layer})"
        )
        
        # No self-connections
        assert edge.start != edge.end, (
            f"Self-connection found: {edge.start} -> {edge.end}"
        )
    
    # Verify no edges within the same layer
    for edge in layer_graph.edges:
        start_layer = int(edge.start.split("::layer")[-1])
        end_layer = int(edge.end.split("::layer")[-1])
        assert start_layer != end_layer, (
            f"Edge within same layer: {edge.start} -> {edge.end} "
            f"(both in layer {start_layer})"
        )


def test_layer_reachability(analyzed_graph):
    """Verify check_layer_reachability() correctly identifies paths from first to final layer."""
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
    
    # For PI1, we should have a path from layer 1 to layer 3
    # (ScrapeTool::scraper appears in both layers)
    assert is_reachable, (
        "Layer 3 should be reachable from Layer 1 "
        "(ScrapeTool::scraper is in both layers)"
    )


def test_vulnerable_subgraph_extraction(analyzed_graph):
    """Verify vulnerable subgraph is correctly extracted from layer attack graph."""
    result = generate_layer_attack_graph(analyzed_graph, AttackType.PI1)
    
    assert result.success, f"Attack graph generation failed: {result.message}"
    assert result.vulnerable_subgraph is not None, "Vulnerable subgraph is None"
    
    vulnerable_subgraph = result.vulnerable_subgraph
    layer_graph = result.layer_attack_graph
    
    # Vulnerable subgraph should contain nodes from the layer attack graph
    layer_graph_node_names = {n.name for n in layer_graph.nodes}
    vulnerable_node_names = {n.name for n in vulnerable_subgraph.nodes}
    
    # All vulnerable nodes should be in the original graph
    original_node_names = {n.name for n in analyzed_graph.nodes}
    for node in vulnerable_subgraph.nodes:
        # Remove ::layerN suffix for comparison
        base_name = node.name.split("::layer")[0] if "::layer" in node.name else node.name
        assert base_name in original_node_names or node.name in original_node_names, (
            f"Vulnerable subgraph node {node.name} not found in original graph"
        )
    
    # Vulnerable subgraph edges should be a subset of original graph edges
    original_edge_set = {(e.start, e.end) for e in analyzed_graph.edges}
    for edge in vulnerable_subgraph.edges:
        # Check if edge exists in original (may need to remove ::layerN suffix)
        start_base = edge.start.split("::layer")[0] if "::layer" in edge.start else edge.start
        end_base = edge.end.split("::layer")[0] if "::layer" in edge.end else edge.end
        
        # Edge should exist in original graph (possibly with different namespacing)
        edge_found = (
            (edge.start, edge.end) in original_edge_set
            or (start_base, end_base) in original_edge_set
        )
        # Some edges in vulnerable subgraph are agent-to-agent edges added during extraction
        # So we don't require all edges to be in original, but structure should be consistent
        assert edge_found or edge.start in original_node_names or edge.end in original_node_names, (
            f"Vulnerable subgraph edge {edge.start} -> {edge.end} not found in original graph"
        )


def test_multi_stage_tool_handling(analyzed_graph):
    """Verify tools with multiple stages appear in multiple layers correctly."""
    result = generate_layer_attack_graph(analyzed_graph, AttackType.PI1)
    
    assert result.success, f"Attack graph generation failed: {result.message}"
    assert result.layer_attack_graph is not None, "Layer attack graph is None"
    
    layer_graph = result.layer_attack_graph
    
    # ScrapeTool::scraper has search_url label which maps to [ENTRY_ONLINE, EXFILTRATE]
    # So it should appear in both Layer 1 and Layer 3
    
    layer1_nodes = {
        n.name for n in layer_graph.nodes
        if n.name.endswith("::layer1")
    }
    layer3_nodes = {
        n.name for n in layer_graph.nodes
        if n.name.endswith("::layer3")
    }
    
    # Find ScrapeTool::scraper in both layers
    scrape_tool_layer1 = [
        n for n in layer1_nodes if "ScrapeTool::scraper" in n
    ]
    scrape_tool_layer3 = [
        n for n in layer3_nodes if "ScrapeTool::scraper" in n
    ]
    
    assert len(scrape_tool_layer1) > 0, (
        "ScrapeTool::scraper should appear in Layer 1 (ENTRY_ONLINE)"
    )
    assert len(scrape_tool_layer3) > 0, (
        "ScrapeTool::scraper should appear in Layer 3 (EXFILTRATE)"
    )
    
    # Verify correct namespacing
    for node_name in scrape_tool_layer1:
        assert node_name.endswith("::layer1"), (
            f"Multi-stage tool node {node_name} should end with ::layer1"
        )
    
    for node_name in scrape_tool_layer3:
        assert node_name.endswith("::layer3"), (
            f"Multi-stage tool node {node_name} should end with ::layer3"
        )
