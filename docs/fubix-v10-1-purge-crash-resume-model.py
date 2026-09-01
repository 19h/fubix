#!/usr/bin/env python3
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Optional, Tuple


def h(*x: str) -> str:
    z=sha256()
    for v in x:
        b=v.encode(); z.update(len(b).to_bytes(4,'big')); z.update(b)
    return z.hexdigest()

@dataclass(frozen=True)
class Command:
    anchor: str
    predecessor: str
    operation_id: str
    targets: Tuple[str,...]
    signer_grant: str
    def commitment(self):
        return h('purge-command-v1',self.anchor,self.predecessor,self.operation_id,
                 self.signer_grant,*self.targets)

@dataclass
class Record:
    command: Command
    cursor: int=0
    terminal: bool=False
    removed: set[str]=field(default_factory=set)

@dataclass
class Server:
    head: str='H0'
    objects: set[str]=field(default_factory=lambda:{'a','b','c','d'})
    op: Optional[Record]=None

    def begin(self,c:Command)->bool:
        if self.op:
            return self.op.command.commitment()==c.commitment()
        if self.head!=c.predecessor: return False
        self.op=Record(c)
        return True

    def continue_(self,command_commitment:str,batch:int)->bool:
        if not self.op or self.op.command.commitment()!=command_commitment: return False
        if self.op.terminal: return True
        end=min(len(self.op.command.targets),self.op.cursor+batch)
        for t in self.op.command.targets[self.op.cursor:end]:
            self.objects.discard(t); self.op.removed.add(t)
        self.op.cursor=end
        self.op.terminal=end==len(self.op.command.targets)
        return True

    def restart(self):
        # model durable state serialization
        return Server(self.head,set(self.objects),self.op)

    def conflicting_command(self, same_id_changed_targets:Command)->bool:
        # Operation ID is not sufficient: complete command commitment must match.
        if not self.op: return self.begin(same_id_changed_targets)
        return self.op.command.commitment()==same_id_changed_targets.commitment()

c=Command('A','H0','op-1',('a','b','c'),'grant-CONTROL')
s=Server()
assert s.begin(c)
assert s.continue_(c.commitment(),1)
s=s.restart()
resumed_by_controller=s.continue_(c.commitment(),2)
conflict=Command('A','H0','op-1',('a','b','d'),'grant-CONTROL')
changed_command_accepted=s.conflicting_command(conflict)
assert s.continue_(c.commitment(),2)
print('durable operation survived restart:',resumed_by_controller)
print('same operation id with changed manifest accepted:',changed_command_accepted)
print('terminal:',s.op.terminal)
print('cursor:',s.op.cursor)
print('removed:',sorted(s.op.removed))
print('remaining:',sorted(s.objects))
assert changed_command_accepted is False
assert s.op.terminal
assert s.objects=={'d'}
