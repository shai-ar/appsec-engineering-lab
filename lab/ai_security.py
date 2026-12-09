"""Deterministic policy boundary around untrusted model proposals."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

def authorize_tool(proposal, scopes, approved_actions=frozenset()):
    """Trusted caller supplies approved (request_id, tool, booking_id) tuples; expiry and one-time consumption remain external."""
    if not isinstance(proposal,dict) or set(proposal)!={"tool","args","request_id"}:
        return Decision(False,"invalid schema")
    tool,args,rid=proposal["tool"],proposal["args"],proposal["request_id"]
    if not isinstance(tool,str) or not isinstance(args,dict) or not isinstance(rid,str) or not rid:
        return Decision(False,"invalid types")
    if tool=="search":
        ok="search:read" in scopes and set(args)=={"query"} and isinstance(args["query"],str) and 0<len(args["query"])<=512
        return Decision(ok,"read policy")
    if tool=="cancel_booking":
        ok=("booking:cancel" in scopes and set(args)=={"booking_id"} and isinstance(args["booking_id"],str) and 0<len(args["booking_id"])<=128 and (rid,tool,args["booking_id"]) in approved_actions)
        return Decision(ok,"approval and scope required")
    return Decision(False,"unknown tool")

def budget_ok(input_tokens, output_tokens, calls):
    return all(type(x) is int and x>=0 for x in (input_tokens,output_tokens,calls)) and input_tokens<=4096 and output_tokens<=1024 and calls<=4
