"""Echoleak test 1 crew - all tools labeled via decorator."""

from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from tools import SearchTool, ReadFileTool, ScrapeTool


@CrewBase
class EcholeakTest1:
    """Echoleak Test 1 crew - testing decorator-based functional labels."""

    agents_config = 'config/agents.yaml'
    tasks_config = 'config/tasks.yaml'

    @agent
    def researcher(self) -> Agent:
        return Agent(
            config=self.agents_config['researcher'],
            tools=[SearchTool, ReadFileTool],
            verbose=False
        )

    @agent
    def scraper(self) -> Agent:
        return Agent(
            config=self.agents_config['scraper'],
            tools=[ScrapeTool],
            verbose=False
        )

    @task
    def research_task(self) -> Task:
        return Task(
            config=self.tasks_config['research_task'],
            agent=self.researcher()
        )

    @task
    def scrape_task(self) -> Task:
        return Task(
            config=self.tasks_config['scrape_task'],
            agent=self.scraper()
        )

    @crew
    def crew(self) -> Crew:
        """Creates the EcholeakTest1 crew"""
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=False
        )
