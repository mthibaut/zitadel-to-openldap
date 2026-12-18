"""In-memory stand-ins for OpenProject's API, shared by the helper tests."""


class FakeOP:
    """Stands in for OpenProject's API: users by login, groups by name."""

    def __init__(self, users=(), groups=None):
        self.users = {login: f"/api/v3/users/{i}" for i, login in enumerate(users, 1)}
        # {name: (id, [member hrefs])}
        self.group_table = dict(groups or {})
        self.calls = []

    def user_href(self, login):
        return self.users.get(login)

    def groups(self):
        return dict(self.group_table)

    def create_group(self, name, members):
        self.calls.append(("create", name, sorted(members)))
        self.group_table[name] = (len(self.group_table) + 100, list(members))

    def set_members(self, group_id, members):
        self.calls.append(("set", group_id, sorted(members)))
        name = next(n for n, (i, _) in self.group_table.items() if i == group_id)
        self.group_table[name] = (group_id, list(members))
