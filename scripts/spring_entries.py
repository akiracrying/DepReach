"""Read direct Spring MVC annotations without retaining annotation arguments."""
_PREFIX = "Lorg/springframework/web/bind/annotation/"
_CONTROLLER = _PREFIX + "RestController;"
_MAPPINGS = {_PREFIX + "GetMapping;": "GET"}


def mappings(cls):
    if _CONTROLLER not in cls.annotations:
        return {}
    return {key: method.annotations.intersection(_MAPPINGS) for key, method in cls.methods.items()
            if not method.annotations.isdisjoint(_MAPPINGS)}
