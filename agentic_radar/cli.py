import datetime
import os
import shlex
import time
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from dotenv import load_dotenv
from pydantic import ValidationError
from typing_extensions import Annotated

from agentic_radar import __version__
from agentic_radar.analysis import (
    Analyzer,
    AutogenAgentChatAnalyzer,
    CrewAIAnalyzer,
    LangGraphAnalyzer,
    N8nAnalyzer,
    OpenAIAgentsAnalyzer,
)
from agentic_radar.graph import Agent
from agentic_radar.mapper import map_vulnerabilities
from agentic_radar.prompt_hardening.harden import harden_agent_prompts
from agentic_radar.prompt_hardening.pipeline import PromptHardeningPipeline
from agentic_radar.prompt_hardening.steps import OpenAIGeneratorStep, PIIProtectionStep
from agentic_radar.report import (
    EdgeDefinition,
    GraphDefinition,
    NodeDefinition,
    generate,
    export_bloodhound_json,
    deconstruct_layer_graph,
)
from agentic_radar.test import Test, load_tests
from agentic_radar.utils import sanitize_graph

load_dotenv()

app = typer.Typer()


class AgenticFramework(str, Enum):
    langgraph = "langgraph"
    crewai = "crewai"
    n8n = "n8n"
    openai_agents = "openai-agents"
    autogen = "autogen"


@app.callback(invoke_without_command=True)
def version_callback(
    version: Annotated[
        Optional[bool],
        typer.Option("--version", is_eager=True),
    ] = None,
):
    if version:
        print(f"SPLX Agentic Radar Version: {__version__}")
        raise typer.Exit()


@app.command("scan", help="Scan code for agentic workflows and generate a report")
def scan(
    framework: Annotated[
        AgenticFramework,
        typer.Argument(
            help="Framework to scan",
        ),
    ],
    input_directory: Annotated[
        str,
        typer.Option(
            "--input-dir",
            "-i",
            help="Path to the directory where all the code is",
            envvar="AGENTIC_RADAR_INPUT_DIRECTORY",
        ),
    ] = ".",
    output_file: Annotated[
        str,
        typer.Option(
            "--output-file",
            "-o",
            help="Where should the output report be stored",
            envvar="AGENTIC_RADAR_OUTPUT_FILE",
        ),
    ] = f"report/html/report_{datetime.datetime.fromtimestamp(time.time()).strftime('%Y%m%d_%H%M%S')}.html",
    harden_prompts: Annotated[
        bool,
        typer.Option(
            "--harden-prompts",
            help="Harden detected system prompts. Requires OPENAI_API_KEY or AZURE_OPENAI_API_KEY. You can set it in .env file or as an environment variable.",
            is_flag=True,
            envvar="AGENTIC_RADAR_HARDEN_PROMPTS",
        ),
    ] = False,
    export_graph_json: Annotated[
        bool,
        typer.Option(
            "--export-graph-json",
            help="Export the graph in JSON format and exit. The output file is specified by the --output-file or -o flag. If the output file ends with .html, it will be replaced with .json.",
            is_flag=True,
            envvar="AGENTIC_RADAR_EXPORT_GRAPH_JSON",
        ),
    ] = False,
    export_bloodhound: Annotated[
        bool,
        typer.Option(
            "--export-bloodhound",
            help="Export graphs to BloodHound Open Graph JSON format",
            is_flag=True,
            envvar="AGENTIC_RADAR_EXPORT_BLOODHOUND",
        ),
    ] = False,
):
    if not os.path.isdir(input_directory):
        print(f"Input directory '{input_directory}' does not exist.")
        raise typer.Exit(code=1)

    analyzer: Analyzer
    if framework == AgenticFramework.langgraph:
        analyzer = LangGraphAnalyzer()
    elif framework == AgenticFramework.crewai:
        analyzer = CrewAIAnalyzer()
    elif framework == AgenticFramework.n8n:
        analyzer = N8nAnalyzer()
    elif framework == AgenticFramework.openai_agents:
        analyzer = OpenAIAgentsAnalyzer()
    elif framework == AgenticFramework.autogen:
        analyzer = AutogenAgentChatAnalyzer()
    else:
        print(f"Unsupported framework: {framework}")
        raise typer.Exit(code=1)

    analyze_and_generate_report(
        framework=framework.value,
        analyzer=analyzer,
        input_directory=input_directory,
        output_file=output_file,
        harden_prompts=harden_prompts,
        export_graph_json=export_graph_json,
        export_bloodhound=export_bloodhound,
    )


def analyze_and_generate_report(
    framework: str,
    analyzer: Analyzer,
    input_directory: str,
    output_file: str,
    harden_prompts: bool,
    export_graph_json: bool = False,
    export_bloodhound: bool = False,
):
    # Ensure report/html and report/json directories exist
    html_dir = "report/html"
    json_dir = "report/json"
    
    if not os.path.exists(html_dir):
        os.makedirs(html_dir, exist_ok=True)
        print(f"Created report directory: {html_dir}")
    if not os.path.exists(json_dir):
        os.makedirs(json_dir, exist_ok=True)
        print(f"Created report directory: {json_dir}")
    
    # If output_file doesn't have a directory, prepend report/html/
    if not os.path.dirname(output_file):
        output_file = os.path.join("report/html", output_file)
    # If output_file has report/ but not report/html/, update it
    elif output_file.startswith("report/") and not output_file.startswith("report/html/"):
        # Extract filename
        filename = os.path.basename(output_file)
        output_file = os.path.join("report/html", filename)
    
    print(f"Analyzing {input_directory} for {framework} graphs")
    # Get project root (current working directory)
    project_root = os.getcwd()
    # Only enable interactive mode for CrewAI (where custom tools are supported)
    interactive = (framework == "crewai")
    graph = analyzer.analyze(
        root_directory=input_directory,
        project_root=project_root,
        interactive=interactive
    )

    if len(graph.nodes) <= 2:  # Only start and end nodes are present
        print(
            f"Agentic Radar didn't find any agentic workflow in input directory: {input_directory}"
        )
        raise typer.Exit(code=1)
    # for node in graph.nodes:
    #     print(node)
    # for edge in graph.edges:
    #     print(edge)
    # Generate attack graphs for CrewAI framework
    if framework == "crewai":
        from agentic_radar.analysis.crewai.attack_graph_generator_v2 import (
            AttackType,
            generate_layer_attack_graph,
        )
        
        # Generate reports for all attack types
        attack_types = [AttackType.PI1, AttackType.PI2, AttackType.PI3]
        
        for attack_type in attack_types:
            print(f"\n{'=' * 80}")
            print(f"Generating {attack_type.value} layer attack graph...")
            print(f"{'=' * 80}")
            
            result = generate_layer_attack_graph(graph, attack_type)

            if result.success and result.layer_attack_graph and result.vulnerable_subgraph:
                print(f"✓ {attack_type.value} layer attack graph generated successfully")
                
                # Generate HTML report for layer attack graph
                layer_graph_def = GraphDefinition(
                    framework=framework,
                    name=f"Layer Attack Graph for {attack_type.value}",
                    nodes=[
                        NodeDefinition.model_validate(n, from_attributes=True) 
                        for n in result.layer_attack_graph.nodes
                    ],
                    edges=[
                        EdgeDefinition.model_validate(e, from_attributes=True) 
                        for e in result.layer_attack_graph.edges
                    ],
                    agents=[Agent.model_validate(a, from_attributes=True) 
                           for a in result.layer_attack_graph.agents],
                    tools=[
                        NodeDefinition.model_validate(t, from_attributes=True) 
                        for t in result.layer_attack_graph.tools
                    ],
                    hardened_prompts={},
                )
                
                # Generate HTML report for vulnerable subgraph
                vulnerable_subgraph_def = GraphDefinition(
                    framework=framework,
                    name=f"Vulnerable Subgraph for {attack_type.value}",
                    nodes=[
                        NodeDefinition.model_validate(n, from_attributes=True) 
                        for n in result.vulnerable_subgraph.nodes
                    ],
                    edges=[
                        EdgeDefinition.model_validate(e, from_attributes=True) 
                        for e in result.vulnerable_subgraph.edges
                    ],
                    agents=[Agent.model_validate(a, from_attributes=True) 
                           for a in result.vulnerable_subgraph.agents],
                    tools=[
                        NodeDefinition.model_validate(t, from_attributes=True) 
                        for t in result.vulnerable_subgraph.tools
                    ],
                    hardened_prompts={},
                )
                
                # Generate layer attack graph report filename
                layer_output_file = output_file.replace(
                    ".html", f"_layer_attack_graph_{attack_type.value}.html"
                )
                if not layer_output_file.endswith(".html"):
                    timestamp = datetime.datetime.fromtimestamp(
                        time.time()
                    ).strftime('%Y%m%d_%H%M%S')
                    layer_output_file = os.path.join("report/html", f"layer_attack_graph_{attack_type.value}_{timestamp}.html")
                # Ensure it's in the report/html directory
                if not os.path.dirname(layer_output_file) or os.path.dirname(layer_output_file) == "report":
                    filename = os.path.basename(layer_output_file)
                    layer_output_file = os.path.join("report/html", filename)
                
                # For PI1: Generate original graph (before deconstruction) to html2/json2
                if attack_type.value == "PI1":
                    # Generate original graph filename for html2
                    original_layer_output_file = layer_output_file.replace("report/html", "report/html2")
                    os.makedirs(os.path.dirname(original_layer_output_file), exist_ok=True)
                    
                    print(f"Generating {attack_type.value} original layer attack graph report...")
                    generate(layer_graph_def, original_layer_output_file, is_attack_graph=True)
                    print(f"✓ {attack_type.value} original layer attack graph report: {original_layer_output_file}")
                    
                    # Export original to BloodHound format if requested
                    if export_bloodhound:
                        # Generate JSON filename in report/json2/
                        base_name = os.path.basename(original_layer_output_file).replace(".html", "_bloodhound.json")
                        original_layer_bloodhound_file = os.path.join("report/json2", base_name)
                        os.makedirs(os.path.dirname(original_layer_bloodhound_file), exist_ok=True)
                        export_bloodhound_json(layer_graph_def, original_layer_bloodhound_file)
                
                # Deconstruct layer graph for all attack types
                # Only deconstruct nodes that form a complete attack chain (vulnerable nodes)
                vulnerable_layer_node_names = result.vulnerable_layer_node_names if result.vulnerable_layer_node_names else None
                layer_graph_def = deconstruct_layer_graph(layer_graph_def, attack_type, vulnerable_layer_node_names)
                
                # Generate vulnerable subgraph report filename
                vulnerable_output_file = output_file.replace(
                    ".html", f"_vulnerable_subgraph_{attack_type.value}.html"
                )
                if not vulnerable_output_file.endswith(".html"):
                    timestamp = datetime.datetime.fromtimestamp(
                        time.time()
                    ).strftime('%Y%m%d_%H%M%S')
                    vulnerable_output_file = os.path.join("report/html", f"vulnerable_subgraph_{attack_type.value}_{timestamp}.html")
                # Ensure it's in the report/html directory
                if not os.path.dirname(vulnerable_output_file) or os.path.dirname(vulnerable_output_file) == "report":
                    filename = os.path.basename(vulnerable_output_file)
                    vulnerable_output_file = os.path.join("report/html", filename)
                
                # Generate split/deconstructed layer attack graph report (for PI1 this is deconstructed, for others it's original)
                print(f"Generating {attack_type.value} layer attack graph report...")
                generate(layer_graph_def, layer_output_file, is_attack_graph=True)
                print(f"✓ {attack_type.value} layer attack graph report: {layer_output_file}")
                
                # Export to BloodHound format if requested
                if export_bloodhound:
                    # Generate JSON filename in report/json/
                    base_name = os.path.basename(layer_output_file).replace(".html", "_bloodhound.json")
                    layer_bloodhound_file = os.path.join("report/json", base_name)
                    export_bloodhound_json(layer_graph_def, layer_bloodhound_file)
                
                print(f"Generating {attack_type.value} vulnerable subgraph report...")
                generate(vulnerable_subgraph_def, vulnerable_output_file, is_attack_graph=True)
                print(f"✓ {attack_type.value} vulnerable subgraph report: {vulnerable_output_file}")
                
                # Export to BloodHound format if requested
                if export_bloodhound:
                    # Generate JSON filename in report/json/
                    base_name = os.path.basename(vulnerable_output_file).replace(".html", "_bloodhound.json")
                    vulnerable_bloodhound_file = os.path.join("report/json", base_name)
                    export_bloodhound_json(vulnerable_subgraph_def, vulnerable_bloodhound_file)

            else:
                print(f"✗ {attack_type.value} layer attack graph generation incomplete: {result.message}")
    
    sanitize_graph(graph)

    if export_graph_json:
        # Generate JSON filename in report/json/
        base_name = os.path.basename(output_file).replace(".html", ".json")
        json_output_file = os.path.join("report/json", base_name)
        with open(json_output_file, "w") as f:
            f.write(graph.model_dump_json(indent=2))
        print(f"Graph exported to {json_output_file}")
        raise typer.Exit(code=0)

    print("Mapping vulnerabilities")
    map_vulnerabilities(graph)

    if harden_prompts:
        if not os.getenv("OPENAI_API_KEY") and not os.getenv("AZURE_OPENAI_API_KEY"):
            print(
                "Hardening system prompts requires OPENAI_API_KEY or AZURE_OPENAI_API_KEY. "
                "You can set it in .env file or as an environment variable."
            )
            raise typer.Exit(code=1)
        print("Hardening system prompts")
        pipeline = PromptHardeningPipeline([OpenAIGeneratorStep(), PIIProtectionStep()])
        hardened_prompts = harden_agent_prompts(graph.agents, pipeline)
    else:
        hardened_prompts = {}

    pydot_graph = GraphDefinition(
        framework=framework,
        name=graph.name,
        nodes=[
            NodeDefinition.model_validate(n, from_attributes=True) for n in graph.nodes
        ],
        edges=[
            EdgeDefinition.model_validate(e, from_attributes=True) for e in graph.edges
        ],
        agents=[Agent.model_validate(a, from_attributes=True) for a in graph.agents],
        tools=[
            NodeDefinition.model_validate(t, from_attributes=True) for t in graph.tools
        ],
        hardened_prompts=hardened_prompts,
    )
    print("Generating report")
    generate(pydot_graph, output_file)
    print(f"Report {output_file} generated")
    
    # Export to BloodHound format if requested
    if export_bloodhound:
        # Generate JSON filename in report/json/
        base_name = os.path.basename(output_file).replace(".html", "_workflow_bloodhound.json")
        bloodhound_file = os.path.join("report/json", base_name)
        export_bloodhound_json(pydot_graph, bloodhound_file)


@app.command(
    "test",
    help="Test agents in an agentic workflow for various vulnerabilities. Requires OPENAI_API_KEY or AZURE_OPENAI_API_KEY set as an environment variable.",
)
def test(
    framework: Annotated[
        AgenticFramework,
        typer.Argument(
            help="Framework of the agentic workflow to test",
        ),
    ],
    entrypoint_script_with_args: Annotated[
        str,
        typer.Argument(
            help='Path to the entrypoint script which runs the agentic workflow, along with any arguments necessary to run it, eg. "myscript.py --arg1 value1 --arg2 value2"',
        ),
    ],
    config: Annotated[
        Optional[Path],
        typer.Option(
            "--config",
            "-c",
            help="Path to the YAML file containing the Agentic Radar Test configuration. If not provided, the default test suite will be used.",
            envvar="AGENTIC_RADAR_TEST_CONFIG_FILE",
        ),
    ] = None,
):
    split_args = shlex.split(entrypoint_script_with_args)
    entrypoint_script = split_args[0]
    extra_args = split_args[1:]
    if not os.path.isfile(entrypoint_script):
        print(f"Entrypoint script '{entrypoint_script}' does not exist.")
        raise typer.Exit(code=1)

    print(f"Testing {entrypoint_script} for {framework} agents")
    try:
        tests: list[Test] = load_tests(config_path=config)
    except (ValidationError, ValueError) as e:
        print(f"Error loading tests: {e}")
        raise typer.Exit(code=1)
    print(f"Loaded {len(tests)} tests")
    if framework == AgenticFramework.openai_agents:
        try:
            import agents  # noqa: F401
        except ImportError:
            print(
                "The OpenAI Agents library is not installed. Please install it using 'pip install openai-agents'."
            )
            raise typer.Exit(code=1)

        from agentic_radar.test import OpenAIAgentsLauncher

        launcher = OpenAIAgentsLauncher(entrypoint_script, extra_args, tests)
    else:
        print(f"Unsupported framework: {framework}")
        raise typer.Exit(code=1)

    launcher.launch()


if __name__ == "__main__":
    app()
