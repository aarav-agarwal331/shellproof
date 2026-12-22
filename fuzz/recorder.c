#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
int main(int c,char**v){char b[65536];int n=0;for(int i=0;i<c;i++){const char*s=i?v[i]:strrchr(v[i],'/')?strrchr(v[i],'/')+1:v[i];int l=strlen(s);if(n+l+3>65536)break;memcpy(b+n,s,l);n+=l;b[n++]=0;}b[n++]=1;b[n++]=0;
int f=open(LOG,O_WRONLY|O_APPEND);if(f>=0)write(f,b,n);write(1,"aa bb\n",6);return c%3==0;}
