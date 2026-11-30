from flask import Flask


def register_blueprints(app: Flask) -> None:
    from .alerts import bp as alerts_bp
    from .auth import bp as auth_bp
    from .dashboard import bp as dashboard_bp
    from .health import bp as health_bp
    from .logs import bp as logs_bp
    from .rules import bp as rules_bp
    from .scenarios import bp as scenarios_bp
    from .stream import bp as stream_bp

    for bp in (auth_bp, logs_bp, rules_bp, alerts_bp, dashboard_bp, stream_bp, scenarios_bp, health_bp):
        app.register_blueprint(bp, url_prefix="/api/v1")
