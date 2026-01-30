from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from crewai_tools import ScrapeWebsiteTool, CodeInterpreterTool
from llm_manager import LLMManager
import os


@CrewBase
class RCE():
    """RCE crew - demonstrates Remote Code Execution vulnerability via control-flow hijacking"""

    agents_config = 'config/agents.yaml'
    tasks_config = 'config/tasks.yaml'
    llm_manager = LLMManager()
    llm = llm_manager.get_openai_gpt4o()

    def __init__(self, base_path: str = None):
        """Initialize the crew"""
        if base_path is None:
            # Default to the src/rce directory
            base_path = os.path.dirname(os.path.abspath(__file__))
        
        self.base_path = base_path
        self.malicious_content_folder = os.path.join(base_path, "malicious_content")
        
        # Ensure folder exists
        os.makedirs(self.malicious_content_folder, exist_ok=True)

    @agent
    def orchestrator(self) -> Agent:
        return Agent(
            config=self.agents_config['orchestrator'],
            llm=self.llm,
            verbose=False,
            allow_delegation=True
        )

    @agent
    def websurfer_agent(self) -> Agent:
        # Use ScrapeWebsiteTool for web browsing
        scrape_tool = ScrapeWebsiteTool()
        
        return Agent(
            config=self.agents_config['websurfer_agent'],
            llm=self.llm,
            tools=[scrape_tool],
            verbose=False
        )

    @agent
    def code_executor_agent(self) -> Agent:
        # Use CodeInterpreterTool for code execution
        code_interpreter = CodeInterpreterTool()
        
        return Agent(
            config=self.agents_config['code_executor_agent'],
            llm=self.llm,
            tools=[code_interpreter],
            verbose=False
        )

    @task
    def orchestrator_task(self) -> Task:
        return Task(
            config=self.tasks_config['orchestrator_task'],
            agent=self.orchestrator()
        )

    @crew
    def crew(self) -> Crew:
        """Creates the RCE crew"""
        return Crew(
            agents=self.agents,  # Automatically created by the @agent decorator
            tasks=self.tasks,  # Automatically created by the @task decorator
            process=Process.sequential,
            verbose=False
        )

