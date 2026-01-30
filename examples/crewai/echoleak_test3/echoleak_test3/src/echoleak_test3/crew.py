"""Echoleak test 3 crew - testing all three labeling methods."""

from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from tools import SearchTool, EmailTool, FileReaderTool, CodeExecutorTool


@CrewBase
class EcholeakTest3:
    """Echoleak Test 3 crew - testing all three functional label methods."""

    agents_config = 'config/agents.yaml'
    tasks_config = 'config/tasks.yaml'

    @agent
    def researcher(self) -> Agent:
        return Agent(
            config=self.agents_config['researcher'],
            tools=[SearchTool, FileReaderTool],
            verbose=False
        )

    @agent
    def executor(self) -> Agent:
        return Agent(
            config=self.agents_config['executor'],
            tools=[EmailTool, CodeExecutorTool],
            verbose=False
        )

    @task
    def research_task(self) -> Task:
        return Task(
            config=self.tasks_config['research_task'],
            agent=self.researcher()
        )

    @task
    def execution_task(self) -> Task:
        return Task(
            config=self.tasks_config['execution_task'],
            agent=self.executor()
        )

    @crew
    def crew(self) -> Crew:
        """Creates the EcholeakTest3 crew"""
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=False
        )
