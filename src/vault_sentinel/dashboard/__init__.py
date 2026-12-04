"""Local-only web dashboard for Vault Sentinel."""

from .app import HitlCoordinator, assert_loopback_host, create_dashboard_app, run_dashboard

__all__ = [
    "HitlCoordinator",
    "assert_loopback_host",
    "create_dashboard_app",
    "run_dashboard",
]
