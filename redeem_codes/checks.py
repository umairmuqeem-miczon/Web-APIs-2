"""Startup check: a redeem code in the environment must follow the code rule (see models.CODE_RULE)."""

from django.core import checks


@checks.register()
def redeem_env_codes_follow_the_rule(app_configs, **kwargs):
    from .models import CODE_RULE, code_problem
    from .projects import PROJECTS

    errors = []
    for project in PROJECTS:
        problem = code_problem(project.setting("REDEEM_CODE", "") or "")
        if problem:
            errors.append(checks.Error(
                f"{project.id}_REDEEM_CODE is not an allowed redeem code. {problem}",
                hint=f"Set {project.id}_REDEEM_CODE to a code that is {CODE_RULE}.",
                id="redeem_codes.E001",
            ))
    return errors
