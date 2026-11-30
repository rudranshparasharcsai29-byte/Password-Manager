from zxcvbn import zxcvbn


def analyze_password(password: str) -> dict:
    result = zxcvbn(password)
    return {
        "score": result["score"],
        "crack_time_display": result["crack_time_display"],
        "feedback": result["feedback"]["warning"],
        "suggestions": result["feedback"]["suggestions"],
    }


def get_strength_label(score: int) -> str:
    labels = ["Very Weak", "Weak", "Fair", "Good", "Strong"]
    return labels[min(score, 4)]


def get_strength_color(score: int) -> str:
    colors = ["#dc2626", "#ea580c", "#ca8a04", "#65a30d", "#16a34a"]
    return colors[min(score, 4)]