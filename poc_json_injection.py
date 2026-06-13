
def loggable_description_dict(d):
    pairs = []
    for key in sorted(d.keys()):
        val = d[key]
        pairs.append(f'"{key}":"{val}"')
    return "{" + ",".join(pairs) + "}"

# Normal case
print(f"Normal: {loggable_description_dict({'key': 'value'})}")

# Injection case
injected_val = 'value", "injected_key": "injected_value'
print(f"Injected: {loggable_description_dict({'key': injected_val})}")
