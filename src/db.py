"""Database connection management and health checks for Neo4j."""

from typing import Any, List, Optional
from neo4j import GraphDatabase, Driver

from src.config import Settings, get_settings


class QueryResult:
    """Encapsulates Cypher query results with FalkorDB-compatible .result_set access."""

    def __init__(self, result_set: List[List[Any]]) -> None:
        self.result_set = result_set


class Neo4jGraph:
    """Graph client interface wrapper over Neo4j driver providing openCypher execution."""

    def __init__(self, driver: Driver, database: Optional[str] = "neo4j") -> None:
        self.driver = driver
        self.database = database or "neo4j"

    def query(self, cypher: str, params: Optional[dict] = None) -> QueryResult:
        """Execute a Cypher query with parameters and return records in result_set."""
        with self.driver.session(database=self.database) as session:
            result = session.run(cypher, params or {})
            rows = [list(record.values()) for record in result]
            return QueryResult(result_set=rows)

    def delete(self) -> None:
        """Clear all nodes and relationships in the active database."""
        with self.driver.session(database=self.database) as session:
            session.run("MATCH (n) DETACH DELETE n")


# Alias for seamless drop-in compatibility across the codebase
Graph = Neo4jGraph

_DRIVER: Optional[Driver] = None


def get_driver(settings: Optional[Settings] = None) -> Driver:
    """Create and return a cached Neo4j driver instance."""
    global _DRIVER
    cfg = settings or get_settings()
    if _DRIVER is None:
        _DRIVER = GraphDatabase.driver(
            cfg.neo4j_uri,
            auth=(cfg.neo4j_username, cfg.neo4j_password),
            connection_timeout=1.0,
        )
    return _DRIVER


def close_driver() -> None:
    """Close the cached Neo4j driver instance if open."""
    global _DRIVER
    if _DRIVER is not None:
        _DRIVER.close()
        _DRIVER = None


def get_graph(graph_name: Optional[str] = None, settings: Optional[Settings] = None) -> Neo4jGraph:
    """Return a Neo4jGraph client selected for NEO4J_DATABASE."""
    cfg = settings or get_settings()
    driver = get_driver(cfg)
    target_graph = graph_name or cfg.neo4j_database
    return Neo4jGraph(driver=driver, database=target_graph)


def ping(settings: Optional[Settings] = None) -> bool:
    """Check connectivity to Neo4j and return True if healthy."""
    cfg = settings or get_settings()
    try:
        driver = get_driver(cfg)
        driver.verify_connectivity()
        return True
    except Exception:
        return False
