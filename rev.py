n=(int("enter the number"))
while n>0:
    rem=n%10
    n=int(n/10)
    rev=rem+rev*10
print("reverse",rev)
