#!/bin/bash
# 원본(A)과 복제품(B)에 같은 명령을 주고 종료 코드·openssl로 읽은 인증서 내용을 비교한다.
A=$1; B=$2; T=D:/Temp/certctl-cmp; rm -rf $T; mkdir -p $T/A $T/B; F=0
export MSYS_NO_PATHCONV=1
run(){ local n=$1; shift; (cd $T/A && "$A" "$@" >o_$n 2>e_$n; echo $? >r_$n) & (cd $T/B && "$B" "$@" >o_$n 2>e_$n; echo $? >r_$n) & wait
 a=$(cat $T/A/r_$n); b=$(cat $T/B/r_$n); [ $a = $b ] && echo "ok   $n rc=$a" || { echo "DIFF $n rc $a/$b | $(head -c 160 $T/A/e_$n) | $(head -c 160 $T/B/e_$n)"; F=1; }; }
crt(){ for d in A B; do openssl x509 -in $T/$d/$1 -noout -subject -issuer -ext basicConstraints,keyUsage,extendedKeyUsage,subjectAltName >$T/$d/x_$1 2>&1
  openssl x509 -in $T/$d/$1 -noout -text | grep -E 'Public-Key|Signature Algorithm' | sort -u >>$T/$d/x_$1; done
 diff $T/A/x_$1 $T/B/x_$1 >$T/d && echo "ok   내용 $1" || { echo "DIFF 내용 $1"; cat $T/d; F=1; }; }
S="C=KR/ST=Seoul/L=Gangnam/O=Any Corp/OU=Dev/CN"
run ca genca --subject "$S=Root" --key ca.key --cert ca.crt --days 100; crt ca.crt
run gen generate --subject "$S=any.com" --san "any.com,*.any.com,127.0.0.1" --key g.key --cert g.crt; crt g.crt
run gen2 gen --nodefault --ku digitalSignature --eku codeSigning --subject "CN=x" --key n.key --cert n.crt; crt n.crt
run sign sign --ca-key ca.key --ca-cert ca.crt --subject CN=a.test --san a.test,::1 --key s.key --cert s.crt; crt s.crt
run signu sign --ca-key ca.key --ca-cert ca.crt --subject CN=b --usage digitalSignature --extusage clientAuth --key u.key --cert u.crt; crt u.crt
run ica sign --is-ca --ca-key ca.key --ca-cert ca.crt --subject CN=Inter --key i.key --cert i.crt; crt i.crt
run leaf sign --ca-key i.key --ca-cert i.crt --subject CN=leaf --san leaf.test --key l.key --cert l.crt; crt l.crt
run v1 verify --cert s.crt --key s.key --ca ca.crt; run v2 verify --cert s.crt --key ca.key; run v3 verify --cert g.crt --ca ca.crt; run v4 verify --cert l.crt --ca i.crt; run v5 verify --cert l.crt --ca ca.crt
run badca sign --ca-key g.key --ca-cert ca.crt --subject CN=z --key z.key --cert z.crt
run badku genca --subject CN=q --ku nope --key q.key --cert q.crt
run badsub genca --subject "ZZ=1/CN=q" --key q1.key --cert q1.crt
run nosub generate --key q2.key --cert q2.crt
run show show s.crt; run show0 show none.crt; run showbad show ca.key; run nocmd bogus; run noflag show
for d in A B; do openssl req -newkey rsa:2048 -nodes -keyout $T/$d/r.key -subj /CN=req.test -addext subjectAltName=DNS:req.test -out $T/$d/r.csr 2>/dev/null; done; run csr show r.csr
run fetch fetch github.com --file f.crt --noout; run fetchbad fetch 127.0.0.1:1
cmp $T/A/f.crt $T/B/f.crt && echo "ok   fetch 결과 동일"
for f in v1 show csr; do echo "--- $f A"; cat $T/A/o_$f; echo "--- $f B"; cat $T/B/o_$f; done
rm -rf $T; echo "FAILED=$F"
