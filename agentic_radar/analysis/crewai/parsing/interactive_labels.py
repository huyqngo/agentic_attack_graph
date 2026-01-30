"""Interactive prompt system for collecting functional labels for custom tools."""

from typing import Dict, List, Optional, Tuple

try:
    import typer
    TYPER_AVAILABLE = True
except ImportError:
    TYPER_AVAILABLE = False

try:
    from rich.console import Console
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


def _categorize_functional_labels() -> Dict[str, List[str]]:
    """Categorize functional labels into groups for better readability.
    
    Returns:
        Dictionary mapping category names to lists of labels in that category.
    """
    categories = {
        "Execute Code": ["execute_code"],
        "Read": ["read_directory", "read_email", "read_local"],
        "Search": ["search_database", "search_media", "search_query", "search_url"],
        "Send": ["send_email"],
        "Write": ["write_local"],
    }
    return categories


def get_valid_functional_labels() -> Tuple[List[str], Dict[str, List[str]]]:
    """Get list of valid functional labels from tool_functional_labels.json.
    
    Returns:
        Tuple of (flat list of all labels, categorized labels dictionary).
    """
    try:
        import json
        import importlib_resources as resources
        json_path = resources.files("agentic_radar.analysis.crewai").joinpath(
            "tool_functional_labels.json"
        )
        json_text = json_path.read_text()
        labels_dict = json.loads(json_text)
        # Extract all non-null values
        all_labels = sorted({v for v in labels_dict.values() if v is not None})
    except (FileNotFoundError, json.JSONDecodeError, ImportError):
        # Return default set if file can't be loaded
        all_labels = sorted([
            "search_query", "search_url", "search_media", "search_database",
            "read_local", "read_directory", "read_email",
            "send_email",
            "execute_code",
            "write_local"
        ])
    
    # Get categories and filter to only include labels that exist
    categories = _categorize_functional_labels()
    filtered_categories = {}
    for category, labels in categories.items():
        filtered_labels = [l for l in labels if l in all_labels]
        if filtered_labels:
            filtered_categories[category] = filtered_labels
    
    # Add any uncategorized labels to a "Other" category
    categorized_labels = set()
    for labels in filtered_categories.values():
        categorized_labels.update(labels)
    uncategorized = [l for l in all_labels if l not in categorized_labels]
    if uncategorized:
        filtered_categories["Other"] = uncategorized
    
    return all_labels, filtered_categories


def prompt_for_functional_labels(
    missing_tools: List[str],
    interactive: bool = True
) -> Dict[str, List[str]]:
    """Prompt user interactively to assign functional labels to custom tools.
    
    Uses a categorized, readable format similar to Claude's interface.
    Supports both single and multiple label selection (option 11).
    
    Args:
        missing_tools: List of tool names that need functional labels
        interactive: Whether to actually prompt (False for non-interactive mode)
    
    Returns:
        Dictionary mapping tool names to list of selected functional labels.
        Returns empty dict if not interactive or typer not available.
    """
    if not interactive or not TYPER_AVAILABLE or not missing_tools:
        return {}
    
    valid_labels, categories = get_valid_functional_labels()
    if not valid_labels:
        print("Warning: No valid functional labels found. Skipping interactive prompts.")
        return {}
    
    results: Dict[str, List[str]] = {}
    
    # Initialize rich console if available
    console = Console() if RICH_AVAILABLE else None
    
    # Create a mapping from number to label
    label_map: Dict[int, str] = {}
    
    # Header
    if console:
        console.print("\n")
        console.print("[bold cyan]╔════════════════════════════════════════════════════════════════╗[/bold cyan]")
        console.print("[bold cyan]║[/bold cyan] [bold white]🔧 Custom Tool Functional Label Assignment[/bold white] [bold cyan]║[/bold cyan]")
        console.print("[bold cyan]╚════════════════════════════════════════════════════════════════╝[/bold cyan]")
        console.print(f"\n[dim]Found [bold]{len(missing_tools)}[/bold] custom tool(s) that need functional labels.[/dim]")
        console.print("[dim]Let's assign the appropriate label for each tool based on what it does.[/dim]\n")
    else:
        print("\n" + "=" * 70)
        print("🔧 Custom Tool Functional Label Assignment")
        print("=" * 70)
        print(f"Found {len(missing_tools)} custom tool(s) missing functional labels.")
        print("Please select the appropriate functional label for each tool.\n")
    
    for tool_name in missing_tools:
        # Reset counter for each tool
        counter = 1
        label_map.clear()
        
        # Tool header
        if console:
            console.print(f"[bold bright_cyan]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold bright_cyan]")
            console.print(f"[bold bright_cyan]📦[/bold bright_cyan] [bold white]Tool:[/bold white] [bright_cyan]{tool_name}[/bright_cyan]")
            console.print(f"[bold bright_cyan]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold bright_cyan]")
            console.print("\n[dim]Select the functional label that best describes what this tool does:[/dim]\n")
        else:
            print(f"\n{'=' * 70}")
            print(f"📦 Tool: {tool_name}")
            print(f"{'=' * 70}")
            print("\nSelect the functional label that best describes what this tool does:\n")
        
        # Display categorized labels
        for category, labels in categories.items():
            if not labels:
                continue
            
            # Display category header
            if console:
                console.print(f"[bold bright_yellow]{category}[/bold bright_yellow]")
            else:
                print(f"{category}")
            
            # Display labels in this category
            for label in labels:
                label_map[counter] = label
                # Format label for display (replace underscores with spaces, title case)
                display_label = label.replace("_", " ").title()
                if console:
                    console.print(f"  [bold green]{counter:2d}.[/bold green] [white]{display_label}[/white] [dim]({label})[/dim]")
                else:
                    print(f"  {counter:2d}. {display_label} ({label})")
                counter += 1
            
            # Add spacing between categories
            if console:
                console.print()
            else:
                print()
        
        # Add multi-select option
        multi_select_option = counter
        if console:
            console.print(f"[bold bright_yellow]Multiple Selection[/bold bright_yellow]")
            console.print(f"  [bold green]{multi_select_option:2d}.[/bold green] [white][Multiple][/white] [dim]Select multiple functional labels (comma-separated, e.g., 1,2,3)[/dim]")
        else:
            print(f"Multiple Selection")
            print(f"  {multi_select_option:2d}. [Multiple] Select multiple functional labels (comma-separated, e.g., 1,2,3)")
        print()
        
        # Prompt for selection
        while True:
            try:
                if console:
                    console.print(f"[bold bright_blue]→[/bold bright_blue] [white]Enter your choice[/white] [dim](1-{counter})[/dim]: ", end="")
                else:
                    print(f"→ Enter your choice (1-{counter}): ", end="")
                
                choice_input = typer.prompt("", type=str, default=None)
                
                if not choice_input:
                    raise ValueError("No input provided")
                
                # Check if it's the multi-select option
                if choice_input.strip() == str(multi_select_option):
                    # Multi-select mode
                    if console:
                        console.print(f"\n[bold bright_cyan]Multi-Select Mode[/bold bright_cyan]")
                        console.print(f"[dim]Enter comma-separated numbers (e.g., 1,2,3) to select multiple labels:[/dim]\n")
                    else:
                        print(f"\nMulti-Select Mode")
                        print(f"Enter comma-separated numbers (e.g., 1,2,3) to select multiple labels:\n")
                    
                    # Prompt for comma-separated choices
                    multi_choice_input = typer.prompt("Enter choices (comma-separated)", type=str, default=None)
                    if not multi_choice_input:
                        raise ValueError("No input provided")
                    
                    # Parse comma-separated numbers
                    try:
                        choices = [int(c.strip()) for c in multi_choice_input.split(",") if c.strip()]
                    except ValueError:
                        if console:
                            console.print(f"[bold red]✗[/bold red] [red]Invalid format.[/red] Please enter comma-separated numbers (e.g., 1,2,3).")
                        else:
                            print(f"✗ Invalid format. Please enter comma-separated numbers (e.g., 1,2,3).")
                        continue
                    
                    # Validate all choices
                    invalid_choices = [c for c in choices if c not in label_map]
                    if invalid_choices:
                        valid_range = f"1-{counter - 1}"
                        if console:
                            console.print(f"[bold red]✗[/bold red] [red]Invalid choice(s): {invalid_choices}.[/red] Please enter numbers between [bold]{valid_range}[/bold].")
                        else:
                            print(f"✗ Invalid choice(s): {invalid_choices}. Please enter numbers between {valid_range}.")
                        continue
                    
                    if not choices:
                        if console:
                            console.print(f"[bold red]✗[/bold red] [red]No valid choices selected.[/red]")
                        else:
                            print(f"✗ No valid choices selected.")
                        continue
                    
                    # Get selected labels
                    selected_labels = [label_map[c] for c in choices]
                    results[tool_name] = selected_labels
                    
                    if console:
                        labels_display = ", ".join([l.replace("_", " ").title() for l in selected_labels])
                        console.print(f"\n[bold green]✓[/bold green] [green]Perfect![/green] Assigned [bold green]{len(selected_labels)}[/bold green] functional label(s) to [bright_cyan]{tool_name}[/bright_cyan]")
                        console.print(f"[dim]   Labels: [bold]{labels_display}[/bold][/dim]\n")
                    else:
                        labels_display = ", ".join([l.replace("_", " ").title() for l in selected_labels])
                        print(f"\n✓ Perfect! Assigned {len(selected_labels)} functional label(s) to '{tool_name}'")
                        print(f"   Labels: {labels_display}\n")
                    break
                
                # Single selection mode
                try:
                    choice = int(choice_input.strip())
                except ValueError:
                    valid_range = f"1-{counter}"
                    if console:
                        console.print(f"[bold red]✗[/bold red] [red]Invalid input.[/red] Please enter a number between [bold]{valid_range}[/bold] or {multi_select_option} for multi-select.")
                    else:
                        print(f"✗ Invalid input. Please enter a number between {valid_range} or {multi_select_option} for multi-select.")
                    continue
                
                if choice in label_map:
                    selected_label = label_map[choice]
                    results[tool_name] = [selected_label]
                    if console:
                        console.print(f"\n[bold green]✓[/bold green] [green]Perfect![/green] Assigned [bold green]{selected_label}[/bold green] to [bright_cyan]{tool_name}[/bright_cyan]")
                        console.print(f"[dim]   This tool will be categorized as: [bold]{selected_label.replace('_', ' ').title()}[/bold][/dim]\n")
                    else:
                        print(f"\n✓ Perfect! Assigned '{selected_label}' to '{tool_name}'")
                        print(f"   This tool will be categorized as: {selected_label.replace('_', ' ').title()}\n")
                    break
                else:
                    valid_range = f"1-{counter}"
                    if console:
                        console.print(f"[bold red]✗[/bold red] [red]Invalid choice.[/red] Please enter a number between [bold]{valid_range}[/bold] or {multi_select_option} for multi-select.")
                    else:
                        print(f"✗ Invalid choice. Please enter a number between {valid_range} or {multi_select_option} for multi-select.")
            except (ValueError, KeyboardInterrupt, EOFError):
                if console:
                    console.print(f"\n[yellow]⊘[/yellow] [yellow]Skipping[/yellow] '{tool_name}'. You can add it to a YAML config file later.")
                else:
                    print(f"\n⊘ Skipping '{tool_name}'. You can add it to a YAML config file later.")
                break
    
    if results:
        if console:
            console.print("[bold cyan]╔════════════════════════════════════════════════════════════════╗[/bold cyan]")
            console.print(f"[bold cyan]║[/bold cyan] [bold green]✓[/bold green] [white]Successfully assigned {len(results)} functional label(s)[/white] [bold cyan]║[/bold cyan]")
            console.print("[bold cyan]╚════════════════════════════════════════════════════════════════╝[/bold cyan]")
            console.print("[dim]Your custom tools are now properly labeled and ready for analysis.[/dim]\n")
        else:
            print("\n" + "=" * 70)
            print(f"✓ Successfully assigned {len(results)} functional label(s).")
            print("=" * 70 + "\n")
    
    return results
