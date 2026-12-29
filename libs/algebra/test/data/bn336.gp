\\ SPDX-License-Identifier: MIT
\\ Reproduce the experimental BN336 instance and pairing vector with PARI/GP:
\\ gp -q -f -s 256M libs/algebra/test/data/bn336.gp
\\ BN polynomials and D twist: draft-irtf-cfrg-pairing-friendly-curves, section 2.3.
\\ Selection: u = 6*2^80 + j*2^27 + 0x26909f1, starting at j=0.
\\ The low bits give 2^28 | r-1. First j with both primes and 5 a nonsquare mod r.
u = 6*2^80 + 5906*2^27 + 0x26909f1;
r = 36*u^4 + 36*u^3 + 18*u^2 + 6*u + 1;
p = r + 6*u^2;
check(b) = if(!b, error("BN336 verification failed"));
check(isprime(p) && isprime(r));
check(logint(p,2)==335 && logint(r,2)==335 && valuation(r-1,2)==29);
check(znprimroot(p)==Mod(5,p) && znprimroot(r)==Mod(5,r));
printf("u=%x\np=%x\nr=%x\n",u,p,r);
for(k=1,2,m=[p,r][k];printf("root=%x R2=%x R3=%x\n",lift(Mod(5,m)^((m-1)>>valuation(m-1,2))),2^768%m,2^1152%m));

E = ellinit([0,5],p);
check(ellcard(E)==r);
y = lift(sqrt(Mod(32,p)));
P = [3,min(y,p-y)];
printf("G1=(3,%x)\n",P[2]);
i = ffgen(Mod(1,p)*(x^2+1),'i);
xi = 2+i;
check(xi^((p^2-1)/2)!=1 && xi^((p^2-1)/3)!=1);
parts(a) = [lift(polcoef(a.pol,0)),lift(polcoef(a.pol,1))];
show2(a) = printf("(%x,%x)\n",parts(a)[1],parts(a)[2]);
show2(xi^((p^2-1)/16));
show2(xi^((p-1)/6));
D = ellinit([0,5/xi]);
h = 2*p-r;
check(ellcard(D)==r*h);
y = sqrt(8+5/xi);
if(parts(y)[2]>p/2,y=-y);
Q = ellmul(D,[2,y],h);
check(Q!=[0] && ellmul(D,Q,r)==[0]);
show2(Q[1]);show2(Q[2]);

\\ Independent optimal Ate reference in a flat Fp[w]/(w^12-4w^6+5).
\\ Evaluate ordinary affine lines with denominators, without Crypto3's
\\ projective formulas, sparse multiplication, or Frobenius tables.
w = ffgen(Mod(1,p)*(x^12-4*x^6+5),'w);
embed(a) = parts(a)[1]+parts(a)[2]*(w^6-2);
T = ellinit([0,5],w);
A = [embed(Q[1])*w^2,embed(Q[2])*w^3];
check(ellisoncurve(T,A));
line(a,b) = {
    my(c=elladd(T,a,b),s);
    if(c==[0],return(P[1]-a[1]));
    s=if(a==b,3*a[1]^2/(2*a[2]),(b[2]-a[2])/(b[1]-a[1]));
    (P[2]-a[2]-s*(P[1]-a[1]))/(P[1]-c[1]);
};
R = A;
f = 1;
bits = binary(6*u+2);
{
    for(k=2,#bits,
        f=f^2*line(R,R); R=elladd(T,R,R);
        if(bits[k],f=f*line(R,A);R=elladd(T,R,A))
    );
}
B = [A[1]^p,A[2]^p];
C = [B[1]^p,-B[2]^p];
f = f*line(R,B)*line(elladd(T,R,B),C);
\\ The existing signed-bit BN final exponentiation includes this multiplier.
e = f^((p^12-1)/r * (2*u*(6*u^2+3*u+1)));
check(e!=1 && e^r==1);
\\ Return coefficients in Crypto3's tower order: w^j v^k (a + b*i).
{
    for(j=0,1,for(k=0,2,
        a=lift(polcoef(e.pol,j+2*k)); b=lift(polcoef(e.pol,j+2*k+6));
        printf("(%x,%x)\n",(a+2*b)%p,b)
    ));
}
quit
