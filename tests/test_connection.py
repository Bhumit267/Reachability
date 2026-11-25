"""Tests for Neo4j database connection and health check."""

from unittest.mock import MagicMock, patch

from src.db import Neo4jGraph, get_graph, ping


def test_neo4j_ping_success() -> None:
    """Verify that ping returns True when connectivity check succeeds."""
    mock_driver = MagicMock()
    mock_driver.verify_connectivity.return_value = None
    with patch("src.db.get_driver", return_value=mock_driver):
        assert ping() is True


def test_neo4j_ping_failure() -> None:
    """Verify that ping returns False when connectivity check fails."""
    mock_driver = MagicMock()
    mock_driver.verify_connectivity.side_effect = Exception("Connection refused")
    with patch("src.db.get_driver", return_value=mock_driver):
        assert ping() is False


def test_neo4j_get_graph() -> None:
    """Verify that get_graph returns a valid Neo4jGraph client instance."""
    mock_driver = MagicMock()
    with patch("src.db.get_driver", return_value=mock_driver):
        graph = get_graph()
        assert isinstance(graph, Neo4jGraph)
        assert graph.database == "neo4j"
