"""Load custom tier assignments from YAML configuration files."""

import os
from pathlib import Path
from typing import Dict, Optional

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


def load_custom_tier_labels_from_yaml(
    project_root: Optional[str] = None,
    input_dir: Optional[str] = None
) -> Dict[str, int]:
    """Load custom tier assignments from YAML configuration file.
    
    Checks both project root and input directory for:
    - `.agentic_radar_tiers.yaml`
    - `agentic_radar_tiers.yaml`
    
    Supports two YAML formats:
    
    Format 1: Node-to-Tier Mapping
    ```yaml
    nodes:
      agent_name: 1
      tool_name::agent_name: 2
      /path/to/file.txt: 3
    ```
    
    Format 2: Tier-to-Nodes Mapping
    ```yaml
    1:
      - orchestrator
      - FileWriterTool
      - gmail/fetch_emails::email_handler_agent
    2:
      - email_handler_agent
      - db_agent
    ```
    
    Args:
        project_root: Path to project root directory (current working directory)
        input_dir: Path to input directory (--input-dir parameter)
    
    Returns:
        Dictionary mapping node names to tier values (positive integers).
        Returns empty dict if no file found or YAML not available.
    """
    if not YAML_AVAILABLE:
        print("Warning: PyYAML not installed. Cannot load YAML config files.")
        return {}
    
    config_file_names = [
        ".agentic_radar_tiers.yaml",
        "agentic_radar_tiers.yaml"
    ]
    
    # Check both locations
    search_dirs = []
    if project_root:
        search_dirs.append(Path(project_root))
    if input_dir:
        search_dirs.append(Path(input_dir))
    
    # Remove duplicates while preserving order
    seen = set()
    unique_dirs = []
    for d in search_dirs:
        if str(d) not in seen:
            seen.add(str(d))
            unique_dirs.append(d)
    
    # Try to find config file in either location
    for search_dir in unique_dirs:
        if not search_dir.exists():
            continue
            
        for config_name in config_file_names:
            config_path = search_dir / config_name
            if config_path.exists() and config_path.is_file():
                try:
                    with open(config_path, "r", encoding="utf-8") as f:
                        config = yaml.safe_load(f)
                    
                    if not isinstance(config, dict):
                        print(f"Warning: Invalid YAML format in {config_path}. Expected dictionary.")
                        continue
                    
                    validated_tiers = {}
                    
                    # Check if it's Format 1: nodes: {node_name: tier}
                    if "nodes" in config:
                        nodes = config.get("nodes", {})
                        if not isinstance(nodes, dict):
                            print(f"Warning: 'nodes' must be a dictionary in {config_path}.")
                            continue
                        
                        # Format 1: node_name -> tier
                        for node_name, tier_value in nodes.items():
                            if not isinstance(node_name, str):
                                print(f"Warning: Invalid node name in {config_path}: {node_name}")
                                continue
                            
                            # Convert tier to integer
                            try:
                                tier = int(tier_value)
                            except (ValueError, TypeError):
                                print(f"Warning: Invalid tier value in {config_path}: {node_name}: {tier_value}. Must be an integer.")
                                continue
                            
                            # Validate tier is positive integer
                            if tier < 1:
                                print(f"Warning: Invalid tier value in {config_path}: {node_name}: {tier}. Must be a positive integer (>= 1).")
                                continue
                            
                            validated_tiers[node_name] = tier
                    
                    else:
                        # Format 2: tier -> [node1, node2, ...]
                        # Check if all top-level keys are integers (tier numbers)
                        for tier_key, node_list in config.items():
                            # Try to parse tier as integer
                            try:
                                tier = int(tier_key)
                            except (ValueError, TypeError):
                                # Skip non-integer keys (might be comments or other metadata)
                                continue
                            
                            # Validate tier is positive integer
                            if tier < 1:
                                print(f"Warning: Invalid tier value in {config_path}: {tier}. Must be a positive integer (>= 1).")
                                continue
                            
                            # Validate node_list is a list
                            if not isinstance(node_list, list):
                                print(f"Warning: Tier {tier} in {config_path} must have a list of nodes, got {type(node_list)}.")
                                continue
                            
                            # Assign tier to all nodes in the list
                            for node_name in node_list:
                                if not isinstance(node_name, str):
                                    print(f"Warning: Invalid node name in tier {tier} in {config_path}: {node_name}")
                                    continue
                                
                                # If node already has a tier, warn but keep the first one
                                if node_name in validated_tiers:
                                    print(f"Warning: Node '{node_name}' appears in multiple tiers in {config_path}. Using tier {validated_tiers[node_name]}.")
                                else:
                                    validated_tiers[node_name] = tier
                    
                    return validated_tiers
                    
                except yaml.YAMLError as e:
                    print(f"Warning: Error parsing YAML file {config_path}: {e}")
                    continue
                except Exception as e:
                    print(f"Warning: Error reading config file {config_path}: {e}")
                    continue
    
    return {}
