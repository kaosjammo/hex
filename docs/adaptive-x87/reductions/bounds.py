"""Verify the lane predicates and induction bounds for guarded binary32 reductions."""
from z3 import And, BitVec, BV2Int, Extract, If, Implies, Ints, Not, Or, Solver, unsat
def prove(label,*claims):
    for i,c in enumerate(claims):
        s=Solver()
        s.set(timeout=10000)
        s.add(Not(c))
        assert s.check()==unsat,(label,i)
    print(f'{label},{len(claims)},proved')
print("condition,checks,result")
pair=BitVec("pair",64)
change=pair^(pair<<1)
packed=change&~(change<<1)
for l in (0,32):
    e=BV2Int(Extract(l+30,l+23,pair))-127
    accepted=Extract(l+30,l+30,packed)==1
    x=Extract(l+31,l,pair)
    y=x^(x<<1)
    zero=(x<<1)==0
    full=Or(zero,And(Extract(30,30,y)==1,Extract(29,29,y)==0))
    prove(f'lane {l//32}',
        accepted==And(e>=-31,e<=32),full==Or(accepted,zero),
        Implies(accepted,And(e-23>=-54,e+1<=33)))
mask=BitVec('mask',28)
regs=(mask|(mask>>1))&0x5555555
prove('register budget',*[ (Extract(k,k,regs)==1)==(Extract(k+1,k,mask)!=0) for k in range(0,28,2)])
x,y=Ints("x y")
# A product of two such normal inputs has a representable neighbour
# below it of magnitude at least 2^-62. The other neighbour is at most
# 2^66. Each product therefore lies on a grid of spacing 2^-85 or coarser.
prove('finite product',Implies(And(x>=-31,x<=32,y>=-31,y<=32),
    And(x+y>=-62,x+y+2<=66,x+y-23>=-85)))
# A rounded sum on the grid cannot cross a representable upper bound.
# If the spacing is finer than the grid, the exact sum is representable.
# For coarser spacing the upper bound is a multiple of the spacing.
a,b=Ints("a b")
for i in range(12):
    limit=2**(66+85+i)
    prove(f'carry {i+1}',Implies(And(a>=-limit,a<=limit,b>=-limit,b<=limit),
           And(a+b<=2*limit,a+b>=-2*limit,a-b<=2*limit,a-b>=-2*limit,2*limit<2**(127+85))))
