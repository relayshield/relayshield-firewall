from stub_screen import screen
class Tool:
    def __init__(self): self.calls = 0
    def execute(self, target): self.calls += 1; return "executed:" + target
def run(target, tool, approved=False):
    verdict = screen(target)
    if verdict == "ALLOW" or (verdict == "REVIEW" and approved):
        return tool.execute(target)
    if verdict == "REVIEW": return "step-up required"
    return "not executed: " + verdict.lower()
