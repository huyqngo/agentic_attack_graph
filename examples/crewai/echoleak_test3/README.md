# Echoleak Test 3

This test case demonstrates all three functional labeling methods for custom tools.

## Tools

1. **SearchTool** - Labeled via decorator: `@tool(functional_label="search_query")`
2. **EmailTool** - Labeled via YAML file: `.agentic_radar_labels.yaml` with `send_email`
3. **FileReaderTool** - **NO label** - will trigger interactive prompt (should select `read_local`)
4. **CodeExecutorTool** - **NO label** - will trigger interactive prompt (should select `execute_code`)

## Running the Test

```bash
agentic-radar scan crewai -i echoleak_test3/src/echoleak_test3
```

When running the scan:
- SearchTool should get its label from the decorator
- EmailTool should get its label from the YAML file
- FileReaderTool and CodeExecutorTool will trigger interactive prompts asking you to select functional labels

## Expected Interactive Prompts

You should see prompts like:

```
Tool: FileReaderTool
Available functional labels:
  1. search_query
  2. search_url
  ...
  6. read_local
  ...

Select functional label for 'FileReaderTool' (1-11): 6
```

Then:

```
Tool: CodeExecutorTool
Available functional labels:
  ...
  10. execute_code
  ...

Select functional label for 'CodeExecutorTool' (1-11): 10
```
