#include "nackle.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define FOR(i,n) for (i = 0;i < n;++i)
#define sv static void

typedef unsigned char u8;
typedef unsigned long u32;
typedef unsigned long long u64;
typedef long long i64;
typedef i64 gf[16];
extern void randombytes(u8 *bytes, u64 byte_count);

static const u8
  _0[16],
  _9[32] = {9};
static const gf
  gf0,
  gf1 = {1},
  _121665 = {0xDB41,1},
  D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203},
  D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406},
  X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169},
  Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666},
  I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

static u32 L32(u32 value,int shift) { return (value << shift) | ((value&0xffffffff) >> (32 - shift)); }

static u32 ld32(const u8 *bytes)
{
  assert(bytes);
  u32 u = bytes[3];
  u = (u<<8)|bytes[2];
  u = (u<<8)|bytes[1];
  return (u<<8)|bytes[0];
}

static u64 dl64(const u8 *bytes)
{
  assert(bytes);
  u64 i,u=0;
  FOR(i,8) u=(u<<8)|bytes[i];
  return u;
}

sv st32(u8 *bytes,u32 value)
{
  assert(bytes);
  int i;
  FOR(i,4) { bytes[i] = value; value >>= 8; }
}

sv ts64(u8 *bytes,u64 value)
{
  assert(bytes);
  int i;
  for (i = 7;i >= 0;--i) { bytes[i] = value; value >>= 8; }
}

static int vn(const u8 *first,const u8 *second,int length)
{
  assert(first);
  assert(second);
  u32 i,d = 0;
  FOR(i,length) d |= first[i]^second[i];
  return (1 & ((d - 1) >> 8)) - 1;
}

int crypto_verify_16(const u8 *first,const u8 *second)
{
  assert(first);
  assert(second);
  return vn(first,second,16);
}

int crypto_verify_32(const u8 *first,const u8 *second)
{
  assert(first);
  assert(second);
  return vn(first,second,32);
}

sv core(u8 *out,const u8 *input,const u8 *key,const u8 *constant,int hash)
{
  assert(out);
  assert(input);
  assert(key);
  assert(constant);
  u32 w[16],x[16],y[16],t[4];
  int i,j,m;

  FOR(i,4) {
    x[5*i] = ld32(constant+4*i);
    x[1+i] = ld32(key+4*i);
    x[6+i] = ld32(input+4*i);
    x[11+i] = ld32(key+16+4*i);
  }

  FOR(i,16) y[i] = x[i];

  FOR(i,20) {
    FOR(j,4) {
      FOR(m,4) t[m] = x[(5*j+4*m)%16];
      t[1] ^= L32(t[0]+t[3], 7);
      t[2] ^= L32(t[1]+t[0], 9);
      t[3] ^= L32(t[2]+t[1],13);
      t[0] ^= L32(t[3]+t[2],18);
      FOR(m,4) w[4*j+(j+m)%4] = t[m];
    }
    FOR(m,16) x[m] = w[m];
  }

  if (hash) {
    FOR(i,16) x[i] += y[i];
    FOR(i,4) {
      x[5*i] -= ld32(constant+4*i);
      x[6+i] -= ld32(input+4*i);
    }
    FOR(i,4) {
      st32(out+4*i,x[5*i]);
      st32(out+16+4*i,x[6+i]);
    }
  } else
    FOR(i,16) st32(out + 4 * i,x[i] + y[i]);
}

int crypto_core_salsa20(u8 *out,const u8 *input,const u8 *key,const u8 *constant)
{
  assert(out);
  assert(input);
  assert(key);
  assert(constant);
  core(out,input,key,constant,0);
  return 0;
}

int crypto_core_hsalsa20(u8 *out,const u8 *input,const u8 *key,const u8 *constant)
{
  assert(out);
  assert(input);
  assert(key);
  assert(constant);
  core(out,input,key,constant,1);
  return 0;
}

static const u8 sigma[16] = "expand 32-byte k";

static int crypto_stream_salsa20_xor_buffered(u8 *ciphertext,const u8 *message,u64 length,const u8 *nonce,const u8 *key)
{
  if (length) {
    assert(ciphertext);
    assert(nonce);
    assert(key);
  }
  u8 z[16],x[64];
  u32 u,i;
  if (!length) return 0;
  FOR(i,16) z[i] = 0;
  FOR(i,8) z[i] = nonce[i];
  while (length >= 64) {
    crypto_core_salsa20(x,z,key,sigma);
    FOR(i,64) ciphertext[i] = (message?message[i]:0) ^ x[i];
    u = 1;
    for (i = 8;i < 16;++i) {
      u += (u32) z[i];
      z[i] = u;
      u >>= 8;
    }
    length -= 64;
    ciphertext += 64;
    if (message) message += 64;
  }
  if (length) {
    crypto_core_salsa20(x,z,key,sigma);
    FOR(i,length) ciphertext[i] = (message?message[i]:0) ^ x[i];
  }
  return 0;
}

static int crypto_stream_salsa20_buffered(u8 *ciphertext,u64 length,const u8 *nonce,const u8 *key)
{
  if (length) {
    assert(ciphertext);
    assert(nonce);
    assert(key);
  }
  return crypto_stream_salsa20_xor_buffered(ciphertext,0,length,nonce,key);
}

static int crypto_stream_buffered(u8 *ciphertext,u64 length,const u8 *nonce,const u8 *key)
{
  assert(nonce);
  assert(key);
  if (length) {
    assert(ciphertext);
  }
  u8 s[32];
  crypto_core_hsalsa20(s,nonce,key,sigma);
  return crypto_stream_salsa20_buffered(ciphertext,length,nonce+16,s);
}

static int crypto_stream_xor_buffered(u8 *ciphertext,const u8 *message,u64 length,const u8 *nonce,const u8 *key)
{
  assert(nonce);
  assert(key);
  if (length) {
    assert(ciphertext);
  }
  u8 s[32];
  crypto_core_hsalsa20(s,nonce,key,sigma);
  return crypto_stream_salsa20_xor_buffered(ciphertext,message,length,nonce+16,s);
}

sv add1305(u32 *sum,const u32 *addend)
{
  assert(sum);
  assert(addend);
  u32 j,u = 0;
  FOR(j,17) {
    u += sum[j] + addend[j];
    sum[j] = u & 255;
    u >>= 8;
  }
}

static const u32 minusp[17] = {
  5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252
} ;

static int crypto_onetimeauth_buffered(u8 *output,const u8 *message,u64 message_len,const u8 *key)
{
  assert(output);
  assert(key);
  if (message_len) {
    assert(message);
  }
  u32 s,i,j,u,x[17],r[17],h[17],c[17],g[17];

  FOR(j,17) r[j]=h[j]=0;
  FOR(j,16) r[j]=key[j];
  r[3]&=15;
  r[4]&=252;
  r[7]&=15;
  r[8]&=252;
  r[11]&=15;
  r[12]&=252;
  r[15]&=15;

  while (message_len > 0) {
    FOR(j,17) c[j] = 0;
    for (j = 0;(j < 16) && (j < message_len);++j) c[j] = message[j];
    c[j] = 1;
    message += j; message_len -= j;
    add1305(h,c);
    FOR(i,17) {
      x[i] = 0;
      FOR(j,17) x[i] += h[j] * ((j <= i) ? r[i - j] : 320 * r[i + 17 - j]);
    }
    FOR(i,17) h[i] = x[i];
    u = 0;
    FOR(j,16) {
      u += h[j];
      h[j] = u & 255;
      u >>= 8;
    }
    u += h[16]; h[16] = u & 3;
    u = 5 * (u >> 2);
    FOR(j,16) {
      u += h[j];
      h[j] = u & 255;
      u >>= 8;
    }
    u += h[16]; h[16] = u;
  }

  FOR(j,17) g[j] = h[j];
  add1305(h,minusp);
  s = -(h[16] >> 7);
  FOR(j,17) h[j] ^= s & (g[j] ^ h[j]);

  FOR(j,16) c[j] = key[j + 16];
  c[16] = 0;
  add1305(h,c);
  FOR(j,16) output[j] = h[j];
  return 0;
}

static int crypto_onetimeauth_verify_buffered(const u8 *authenticator,const u8 *message,u64 message_len,const u8 *key)
{
  assert(authenticator);
  assert(key);
  if (message_len) {
    assert(message);
  }
  u8 x[16];
  crypto_onetimeauth_buffered(x,message,message_len,key);
  return crypto_verify_16(authenticator,x);
}

static int crypto_secretbox_buffered(u8 *ciphertext,const u8 *message,u64 message_len,const u8 *nonce,const u8 *key)
{
  int i;
  if (message_len < 32) return -1;
  assert(ciphertext);
  assert(message);
  assert(nonce);
  assert(key);
  crypto_stream_xor_buffered(ciphertext,message,message_len,nonce,key);
  crypto_onetimeauth_buffered(ciphertext + 16,ciphertext + 32,message_len - 32,ciphertext);
  FOR(i,16) ciphertext[i] = 0;
  return 0;
}

static int crypto_secretbox_open_buffered(u8 *message,const u8 *ciphertext,u64 ciphertext_len,const u8 *nonce,const u8 *key)
{
  int i;
  u8 x[32];
  if (ciphertext_len < 32) return -1;
  assert(message);
  assert(ciphertext);
  assert(nonce);
  assert(key);
  crypto_stream_buffered(x,32,nonce,key);
  if (crypto_onetimeauth_verify_buffered(ciphertext + 16,ciphertext + 32,ciphertext_len - 32,x) != 0) return -1;
  crypto_stream_xor_buffered(message,ciphertext,ciphertext_len,nonce,key);
  FOR(i,32) message[i] = 0;
  return 0;
}

sv set25519(gf result, const gf source)
{
  assert(result);
  assert(source);
  int i;
  FOR(i,16) result[i]=source[i];
}

sv car25519(gf value)
{
  assert(value);
  int i;
  i64 c;
  FOR(i,16) {
    value[i]+=(1LL<<16);
    c=value[i]>>16;
    value[(i+1)*(i<15)]+=c-1+37*(c-1)*(i==15);
    value[i]-=c<<16;
  }
}

sv sel25519(gf first,gf second,int select_second)
{
  assert(first);
  assert(second);
  i64 t,i,c=~(select_second-1);
  FOR(i,16) {
    t= c&(first[i]^second[i]);
    first[i]^=t;
    second[i]^=t;
  }
}

sv pack25519(u8 *output,const gf value)
{
  assert(output);
  assert(value);
  int i,j,b;
  gf m,t;
  FOR(i,16) t[i]=value[i];
  car25519(t);
  car25519(t);
  car25519(t);
  FOR(j,2) {
    m[0]=t[0]-0xffed;
    for(i=1;i<15;i++) {
      m[i]=t[i]-0xffff-((m[i-1]>>16)&1);
      m[i-1]&=0xffff;
    }
    m[15]=t[15]-0x7fff-((m[14]>>16)&1);
    b=(m[15]>>16)&1;
    m[14]&=0xffff;
    sel25519(t,m,1-b);
  }
  FOR(i,16) {
    output[2*i]=t[i]&0xff;
    output[2*i+1]=t[i]>>8;
  }
}

static int neq25519(const gf first, const gf second)
{
  assert(first);
  assert(second);
  u8 c[32],d[32];
  pack25519(c,first);
  pack25519(d,second);
  return crypto_verify_32(c,d);
}

static u8 par25519(const gf value)
{
  assert(value);
  u8 d[32];
  pack25519(d,value);
  return d[0]&1;
}

sv unpack25519(gf output, const u8 *bytes)
{
  assert(output);
  assert(bytes);
  int i;
  FOR(i,16) output[i]=bytes[2*i]+((i64)bytes[2*i+1]<<8);
  output[15]&=0x7fff;
}

sv A(gf output,const gf first,const gf second)
{
  assert(output);
  assert(first);
  assert(second);
  int i;
  FOR(i,16) output[i]=first[i]+second[i];
}

sv Z(gf output,const gf first,const gf second)
{
  assert(output);
  assert(first);
  assert(second);
  int i;
  FOR(i,16) output[i]=first[i]-second[i];
}

sv M(gf output,const gf first,const gf second)
{
  assert(output);
  assert(first);
  assert(second);
  i64 i,j,t[31];
  FOR(i,31) t[i]=0;
  FOR(i,16) FOR(j,16) t[i+j]+=first[i]*second[j];
  FOR(i,15) t[i]+=38*t[i+16];
  FOR(i,16) output[i]=t[i];
  car25519(output);
  car25519(output);
}

sv S(gf output,const gf value)
{
  assert(output);
  assert(value);
  M(output,value,value);
}

sv inv25519(gf output,const gf input)
{
  assert(output);
  assert(input);
  gf c;
  int a;
  FOR(a,16) c[a]=input[a];
  for(a=253;a>=0;a--) {
    S(c,c);
    if(a!=2&&a!=4) M(c,c,input);
  }
  FOR(a,16) output[a]=c[a];
}

sv pow2523(gf output,const gf input)
{
  assert(output);
  assert(input);
  gf c;
  int a;
  FOR(a,16) c[a]=input[a];
  for(a=250;a>=0;a--) {
    S(c,c);
    if(a!=1) M(c,c,input);
  }
  FOR(a,16) output[a]=c[a];
}

int crypto_scalarmult(u8 *result,const u8 *scalar,const u8 *point)
{
  assert(result);
  assert(scalar);
  assert(point);
  u8 z[32];
  i64 x[80],r,i;
  gf a,b,c,d,e,f;
  FOR(i,31) z[i]=scalar[i];
  z[31]=(scalar[31]&127)|64;
  z[0]&=248;
  unpack25519(x,point);
  FOR(i,16) {
    b[i]=x[i];
    d[i]=a[i]=c[i]=0;
  }
  a[0]=d[0]=1;
  for(i=254;i>=0;--i) {
    r=(z[i>>3]>>(i&7))&1;
    sel25519(a,b,r);
    sel25519(c,d,r);
    A(e,a,c);
    Z(a,a,c);
    A(c,b,d);
    Z(b,b,d);
    S(d,e);
    S(f,a);
    M(a,c,a);
    M(c,b,e);
    A(e,a,c);
    Z(a,a,c);
    S(b,a);
    Z(c,d,f);
    M(a,c,_121665);
    A(a,a,d);
    M(c,c,a);
    M(a,d,f);
    M(d,b,x);
    S(b,e);
    sel25519(a,b,r);
    sel25519(c,d,r);
  }
  FOR(i,16) {
    x[i+16]=a[i];
    x[i+32]=c[i];
    x[i+48]=b[i];
    x[i+64]=d[i];
  }
  inv25519(x+32,x+32);
  M(x+16,x+16,x+32);
  pack25519(result,x+16);
  return 0;
}

int crypto_scalarmult_base(u8 *result,const u8 *scalar)
{
  assert(result);
  assert(scalar);
  return crypto_scalarmult(result,scalar,_9);
}

int crypto_box_keypair(u8 *public_key,u8 *secret_key)
{
  assert(public_key);
  assert(secret_key);
  randombytes(secret_key,32);
  return crypto_scalarmult_base(public_key,secret_key);
}

int crypto_box_beforenm(u8 *shared_key,const u8 *public_key,const u8 *secret_key)
{
  assert(shared_key);
  assert(public_key);
  assert(secret_key);
  u8 s[32];
  crypto_scalarmult(s,secret_key,public_key);
  return crypto_core_hsalsa20(shared_key,_0,s,sigma);
}

static int crypto_box_afternm_buffered(u8 *ciphertext,const u8 *message,u64 message_len,const u8 *nonce,const u8 *shared_key)
{
  assert(ciphertext);
  assert(message);
  assert(nonce);
  assert(shared_key);
  return crypto_secretbox_buffered(ciphertext,message,message_len,nonce,shared_key);
}

static int crypto_box_open_afternm_buffered(u8 *message,const u8 *ciphertext,u64 ciphertext_len,const u8 *nonce,const u8 *shared_key)
{
  assert(message);
  assert(ciphertext);
  assert(nonce);
  assert(shared_key);
  return crypto_secretbox_open_buffered(message,ciphertext,ciphertext_len,nonce,shared_key);
}

static int crypto_box_buffered(u8 *ciphertext,const u8 *message,u64 message_len,const u8 *nonce,const u8 *receiver_public_key,const u8 *sender_secret_key)
{
  assert(ciphertext);
  assert(message);
  assert(nonce);
  assert(receiver_public_key);
  assert(sender_secret_key);
  u8 k[32];
  crypto_box_beforenm(k,receiver_public_key,sender_secret_key);
  return crypto_box_afternm_buffered(ciphertext,message,message_len,nonce,k);
}

static int crypto_box_open_buffered(u8 *message,const u8 *ciphertext,u64 ciphertext_len,const u8 *nonce,const u8 *sender_public_key,const u8 *receiver_secret_key)
{
  assert(message);
  assert(ciphertext);
  assert(nonce);
  assert(sender_public_key);
  assert(receiver_secret_key);
  u8 k[32];
  crypto_box_beforenm(k,sender_public_key,receiver_secret_key);
  return crypto_box_open_afternm_buffered(message,ciphertext,ciphertext_len,nonce,k);
}

static u64 R(u64 value,int shift) { return (value >> shift) | (value << (64 - shift)); }
static u64 Ch(u64 first,u64 second,u64 third) { return (first & second) ^ (~first & third); }
static u64 Maj(u64 first,u64 second,u64 third) { return (first & second) ^ (first & third) ^ (second & third); }
static u64 Sigma0(u64 value) { return R(value,28) ^ R(value,34) ^ R(value,39); }
static u64 Sigma1(u64 value) { return R(value,14) ^ R(value,18) ^ R(value,41); }
static u64 sigma0(u64 value) { return R(value, 1) ^ R(value, 8) ^ (value >> 7); }
static u64 sigma1(u64 value) { return R(value,19) ^ R(value,61) ^ (value >> 6); }

static const u64 K[80] = 
{
  0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
  0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
  0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
  0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
  0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
  0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
  0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
  0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
  0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
  0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
  0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
  0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
  0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
  0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
  0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
  0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static int crypto_hashblocks_buffered(u8 *state,const u8 *message,u64 message_len)
{
  assert(state);
  if (message_len >= 128) {
    assert(message);
  }
  u64 z[8],b[8],a[8],w[16],t;
  int i,j;

  FOR(i,8) z[i] = a[i] = dl64(state + 8 * i);

  while (message_len >= 128) {
    FOR(i,16) w[i] = dl64(message + 8 * i);

    FOR(i,80) {
      FOR(j,8) b[j] = a[j];
      t = a[7] + Sigma1(a[4]) + Ch(a[4],a[5],a[6]) + K[i] + w[i%16];
      b[7] = t + Sigma0(a[0]) + Maj(a[0],a[1],a[2]);
      b[3] += t;
      FOR(j,8) a[(j+1)%8] = b[j];
      if (i%16 == 15)
	FOR(j,16)
	  w[j] += w[(j+9)%16] + sigma0(w[(j+1)%16]) + sigma1(w[(j+14)%16]);
    }

    FOR(i,8) { a[i] += z[i]; z[i] = a[i]; }

    message += 128;
    message_len -= 128;
  }

  FOR(i,8) ts64(state+8*i,z[i]);

  return message_len;
}

static const u8 iv[64] = {
  0x6a,0x09,0xe6,0x67,0xf3,0xbc,0xc9,0x08,
  0xbb,0x67,0xae,0x85,0x84,0xca,0xa7,0x3b,
  0x3c,0x6e,0xf3,0x72,0xfe,0x94,0xf8,0x2b,
  0xa5,0x4f,0xf5,0x3a,0x5f,0x1d,0x36,0xf1,
  0x51,0x0e,0x52,0x7f,0xad,0xe6,0x82,0xd1,
  0x9b,0x05,0x68,0x8c,0x2b,0x3e,0x6c,0x1f,
  0x1f,0x83,0xd9,0xab,0xfb,0x41,0xbd,0x6b,
  0x5b,0xe0,0xcd,0x19,0x13,0x7e,0x21,0x79
} ;

static int crypto_hash_buffered(u8 *output,const u8 *message,u64 message_len)
{
  assert(output);
  assert(message);
  u8 h[64],x[256];
  u64 i,b = message_len;

  FOR(i,64) h[i] = iv[i];

  crypto_hashblocks_buffered(h,message,message_len);
  message += message_len;
  message_len &= 127;
  message -= message_len;

  FOR(i,256) x[i] = 0;
  FOR(i,message_len) x[i] = message[i];
  x[message_len] = 128;

  message_len = 256-128*(message_len<112);
  x[message_len-9] = b >> 61;
  ts64(x+message_len-8,b<<3);
  crypto_hashblocks_buffered(h,x,message_len);

  FOR(i,64) output[i] = h[i];

  return 0;
}

sv add(gf first[4],gf second[4])
{
  assert(first);
  assert(second);
  gf a,b,c,d,t,e,f,g,h;
  
  Z(a, first[1], first[0]);
  Z(t, second[1], second[0]);
  M(a, a, t);
  A(b, first[0], first[1]);
  A(t, second[0], second[1]);
  M(b, b, t);
  M(c, first[3], second[3]);
  M(c, c, D2);
  M(d, first[2], second[2]);
  A(d, d, d);
  Z(e, b, a);
  Z(f, d, c);
  A(g, d, c);
  A(h, b, a);

  M(first[0], e, f);
  M(first[1], h, g);
  M(first[2], g, f);
  M(first[3], e, h);
}

sv cswap(gf first[4],gf second[4],u8 swap)
{
  assert(first);
  assert(second);
  int i;
  FOR(i,4)
    sel25519(first[i],second[i],swap);
}

sv pack(u8 *result,gf point[4])
{
  assert(result);
  assert(point);
  gf tx, ty, zi;
  inv25519(zi, point[2]); 
  M(tx, point[0], zi);
  M(ty, point[1], zi);
  pack25519(result, ty);
  result[31] ^= par25519(tx) << 7;
}

sv scalarmult(gf result[4],gf point[4],const u8 *scalar)
{
  assert(result);
  assert(point);
  assert(scalar);
  int i;
  set25519(result[0],gf0);
  set25519(result[1],gf1);
  set25519(result[2],gf1);
  set25519(result[3],gf0);
  for (i = 255;i >= 0;--i) {
    u8 b = (scalar[i/8]>>(i&7))&1;
    cswap(result,point,b);
    add(point,result);
    add(result,result);
    cswap(result,point,b);
  }
}

sv scalarbase(gf result[4],const u8 *scalar)
{
  assert(result);
  assert(scalar);
  gf q[4];
  set25519(q[0],X);
  set25519(q[1],Y);
  set25519(q[2],gf1);
  M(q[3],X,Y);
  scalarmult(result,q,scalar);
}

int crypto_sign_ed25519_tweet_seed_keypair(u8 *public_key, u8 *secret_key,
  const u8 *seed)
{
  assert(public_key);
  assert(secret_key);
  assert(seed);
  u8 d[64];
  gf p[4];
  memcpy(secret_key,seed,32);
  crypto_hash_buffered(d,seed,32);
  d[0] &= 248;
  d[31] &= 127;
  d[31] |= 64;

  scalarbase(p,d);
  pack(public_key,p);

  memcpy(secret_key + 32,public_key,32);
  memset(d,0,sizeof(d));
  return 0;
}

int crypto_sign_keypair(u8 *public_key, u8 *secret_key)
{
  assert(public_key);
  assert(secret_key);
  u8 seed[32];
  randombytes(seed,sizeof(seed));
  int result = crypto_sign_ed25519_tweet_seed_keypair(public_key,secret_key,seed);
  memset(seed,0,sizeof(seed));
  return result;
}

static const u64 L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};

sv modL(u8 *result,i64 values[64])
{
  assert(result);
  assert(values);
  i64 carry,i,j;
  for (i = 63;i >= 32;--i) {
    carry = 0;
    for (j = i - 32;j < i - 12;++j) {
      values[j] += carry - 16 * values[i] * L[j - (i - 32)];
      carry = (values[j] + 128) >> 8;
      values[j] -= carry << 8;
    }
    values[j] += carry;
    values[i] = 0;
  }
  carry = 0;
  FOR(j,32) {
    values[j] += carry - (values[31] >> 4) * L[j];
    carry = values[j] >> 8;
    values[j] &= 255;
  }
  FOR(j,32) values[j] -= carry * L[j];
  FOR(i,32) {
    values[i+1] += values[i] >> 8;
    result[i] = values[i] & 255;
  }
}

sv reduce(u8 *bytes)
{
  assert(bytes);
  i64 x[64],i;
  FOR(i,64) x[i] = (u64) bytes[i];
  FOR(i,64) bytes[i] = 0;
  modL(bytes,x);
}

static int crypto_sign_buffered(u8 *signed_message,u64 *signed_message_len,const u8 *message,u64 message_len,const u8 *secret_key)
{
  assert(signed_message);
  assert(signed_message_len);
  if (message_len) {
    assert(message);
  }
  assert(secret_key);
  u8 d[64],h[64],r[64];
  i64 i,j,x[64];
  gf p[4];

  crypto_hash_buffered(d, secret_key, 32);
  d[0] &= 248;
  d[31] &= 127;
  d[31] |= 64;

  *signed_message_len = message_len+64;
  FOR(i,message_len) signed_message[64 + i] = message[i];
  FOR(i,32) signed_message[32 + i] = d[32 + i];

  crypto_hash_buffered(r, signed_message+32, message_len+32);
  reduce(r);
  scalarbase(p,r);
  pack(signed_message,p);

  FOR(i,32) signed_message[i+32] = secret_key[i+32];
  crypto_hash_buffered(h,signed_message,message_len + 64);
  reduce(h);

  FOR(i,64) x[i] = 0;
  FOR(i,32) x[i] = (u64) r[i];
  FOR(i,32) FOR(j,32) x[i+j] += h[i] * (u64) d[j];
  modL(signed_message + 32,x);

  return 0;
}

static int unpackneg(gf result[4],const u8 public_key[32])
{
  assert(result);
  assert(public_key);
  gf t, chk, num, den, den2, den4, den6;
  set25519(result[2],gf1);
  unpack25519(result[1],public_key);
  S(num,result[1]);
  M(den,num,D);
  Z(num,num,result[2]);
  A(den,result[2],den);

  S(den2,den);
  S(den4,den2);
  M(den6,den4,den2);
  M(t,den6,num);
  M(t,t,den);

  pow2523(t,t);
  M(t,t,num);
  M(t,t,den);
  M(t,t,den);
  M(result[0],t,den);

  S(chk,result[0]);
  M(chk,chk,den);
  if (neq25519(chk, num)) M(result[0],result[0],I);

  S(chk,result[0]);
  M(chk,chk,den);
  if (neq25519(chk, num)) return -1;

  if (par25519(result[0]) == (public_key[31]>>7)) Z(result[0],gf0,result[0]);

  M(result[3],result[0],result[1]);
  return 0;
}

static int crypto_sign_open_buffered(u8 *message,u64 *message_len,const u8 *signed_message,u64 signed_message_len,const u8 *public_key)
{
  assert(message_len);
  int i;
  u8 t[32],h[64];
  gf p[4],q[4];

  *message_len = -1;
  if (signed_message_len < 64) return -1;
  assert(message);
  assert(signed_message);
  assert(public_key);

  if (unpackneg(q,public_key)) return -1;

  FOR(i,signed_message_len) message[i] = signed_message[i];
  FOR(i,32) message[i+32] = public_key[i];
  crypto_hash_buffered(h,message,signed_message_len);
  reduce(h);
  scalarmult(p,q,h);

  scalarbase(q,signed_message + 32);
  add(p,q);
  pack(t,p);

  signed_message_len -= 64;
  if (crypto_verify_32(signed_message, t)) {
    FOR(i,signed_message_len) message[i] = 0;
    return -1;
  }

  FOR(i,signed_message_len) message[i] = signed_message[i + 64];
  *message_len = signed_message_len;
  return 0;
}

typedef struct {
  u8 state[64];
  u8 block[128];
  u64 length;
  size_t used;
} nackle_sha512_t;

typedef struct {
  u32 r[17];
  u32 h[17];
  u8 pad[16];
  u8 block[16];
  size_t used;
} nackle_poly1305_t;

typedef struct {
  u8 key[32];
  u8 state[16];
  u8 block[64];
  size_t used;
} nackle_salsa20_t;

static int nackle_io_valid(nackle_t *io,int need_get,int need_put)
{
  if (!io) return -1;
  if (io->error) return -1;
  if ((need_get && !io->get) || (need_put && !io->put)) {
    io->error = 1;
    return -1;
  }
  return 0;
}

int nackle_get(nackle_t *io)
{
  assert(io);
  int ch;
  if (nackle_io_valid(io,1,0) < 0) return EOF;
  ch = io->get(io->in);
  if (ch < EOF || ch > UCHAR_MAX) {
    io->error = 1;
    return EOF;
  }
  return ch;
}

int nackle_put(nackle_t *io,int ch)
{
  assert(io);
  int result;
  if (nackle_io_valid(io,0,1) < 0) return EOF;
  result = io->put(io->out,ch);
  if (result < 0) {
    io->error = 1;
    return EOF;
  }
  return result;
}

static int nackle_io_failed(nackle_t *io)
{
  return io && io->error;
}

static void nackle_sha512_init(nackle_sha512_t *ctx)
{
  assert(ctx);
  memcpy(ctx->state,iv,sizeof(ctx->state));
  ctx->length = 0;
  ctx->used = 0;
}

static int nackle_sha512_update(nackle_sha512_t *ctx,const u8 *data,size_t length)
{
  assert(ctx);
  if (length) {
    assert(data);
  }
  size_t take;
  if ((u64)length > ~(u64)0 - ctx->length) return -1;
  ctx->length += (u64)length;
  while (length) {
    take = sizeof(ctx->block) - ctx->used;
    if (take > length) take = length;
    memcpy(ctx->block + ctx->used,data,take);
    ctx->used += take;
    data += take;
    length -= take;
    if (ctx->used == sizeof(ctx->block)) {
      if (crypto_hashblocks_buffered(ctx->state,ctx->block,sizeof(ctx->block)) != 0)
        return -1;
      ctx->used = 0;
    }
  }
  return 0;
}

static void nackle_sha512_final(nackle_sha512_t *ctx,u8 digest[64])
{
  assert(ctx);
  assert(digest);
  u8 final[256] = {0};
  size_t padded = ctx->used < 112 ? 128 : 256;
  memcpy(final,ctx->block,ctx->used);
  final[ctx->used] = 128;
  ts64(final + padded - 8,ctx->length << 3);
  ts64(final + padded - 16,ctx->length >> 61);
  crypto_hashblocks_buffered(ctx->state,final,padded);
  memcpy(digest,ctx->state,64);
}

static void nackle_poly1305_block(nackle_poly1305_t *ctx,const u8 *block,size_t length)
{
  assert(ctx);
  if (length) {
    assert(block);
  }
  u32 c[17] = {0},x[17],i,j,u;
  for (j = 0;j < length;++j) c[j] = block[j];
  c[length] = 1;
  add1305(ctx->h,c);
  for (i = 0;i < 17;++i) {
    x[i] = 0;
    for (j = 0;j < 17;++j)
      x[i] += ctx->h[j] * ((j <= i) ? ctx->r[i-j] : 320 * ctx->r[i+17-j]);
  }
  for (i = 0;i < 17;++i) ctx->h[i] = x[i];
  u = 0;
  for (j = 0;j < 16;++j) {
    u += ctx->h[j];
    ctx->h[j] = u & 255;
    u >>= 8;
  }
  u += ctx->h[16];
  ctx->h[16] = u & 3;
  u = 5 * (u >> 2);
  for (j = 0;j < 16;++j) {
    u += ctx->h[j];
    ctx->h[j] = u & 255;
    u >>= 8;
  }
  u += ctx->h[16];
  ctx->h[16] = u;
}

static void nackle_poly1305_init(nackle_poly1305_t *ctx,const u8 key[32])
{
  assert(ctx);
  assert(key);
  memset(ctx,0,sizeof(*ctx));
  for (u32 j = 0;j < 16;++j) ctx->r[j] = key[j];
  ctx->r[3] &= 15;
  ctx->r[4] &= 252;
  ctx->r[7] &= 15;
  ctx->r[8] &= 252;
  ctx->r[11] &= 15;
  ctx->r[12] &= 252;
  ctx->r[15] &= 15;
  memcpy(ctx->pad,key + 16,16);
}

static void nackle_poly1305_update(nackle_poly1305_t *ctx,const u8 *data,size_t length)
{
  assert(ctx);
  if (length) {
    assert(data);
  }
  size_t take;
  while (length) {
    take = sizeof(ctx->block) - ctx->used;
    if (take > length) take = length;
    memcpy(ctx->block + ctx->used,data,take);
    ctx->used += take;
    data += take;
    length -= take;
    if (ctx->used == sizeof(ctx->block)) {
      nackle_poly1305_block(ctx,ctx->block,sizeof(ctx->block));
      ctx->used = 0;
    }
  }
}

static void nackle_poly1305_final(nackle_poly1305_t *ctx,u8 tag[16])
{
  assert(ctx);
  assert(tag);
  u32 g[17],c[17] = {0},s;
  if (ctx->used) nackle_poly1305_block(ctx,ctx->block,ctx->used);
  memcpy(g,ctx->h,sizeof(g));
  add1305(ctx->h,minusp);
  s = -(ctx->h[16] >> 7);
  for (u32 j = 0;j < 17;++j) ctx->h[j] ^= s & (g[j] ^ ctx->h[j]);
  for (u32 j = 0;j < 16;++j) c[j] = ctx->pad[j];
  add1305(ctx->h,c);
  for (u32 j = 0;j < 16;++j) tag[j] = (u8)ctx->h[j];
}

static void nackle_salsa20_init(nackle_salsa20_t *ctx,const u8 nonce[24],
  const u8 key[32],int extended)
{
  assert(ctx);
  assert(nonce);
  assert(key);
  memset(ctx,0,sizeof(*ctx));
  if (extended) {
    crypto_core_hsalsa20(ctx->key,nonce,key,sigma);
    memcpy(ctx->state,nonce + 16,8);
  } else {
    memcpy(ctx->key,key,32);
    memcpy(ctx->state,nonce,8);
  }
  ctx->used = sizeof(ctx->block);
}

static u8 nackle_salsa20_next(nackle_salsa20_t *ctx)
{
  assert(ctx);
  if (ctx->used == sizeof(ctx->block)) {
    crypto_core_salsa20(ctx->block,ctx->state,ctx->key,sigma);
    for (u32 i = 8;i < 16;++i) {
      if (++ctx->state[i]) break;
    }
    ctx->used = 0;
  }
  return ctx->block[ctx->used++];
}

static int nackle_stream(nackle_t *io,const u8 *nonce,
  const u8 *key,int extended,int xor_input)
{
  assert(io);
  assert(nonce);
  assert(key);
  nackle_salsa20_t stream;
  int ch;
  if (nackle_io_valid(io,1,1) < 0 ||
      !nonce || !key) return -1;
  nackle_salsa20_init(&stream,nonce,key,extended);
  while ((ch = nackle_get(io)) != EOF) {
    u8 value = nackle_salsa20_next(&stream);
    if (xor_input) value ^= (u8)ch;
    if (nackle_put(io,value) == EOF) return -1;
  }
  return nackle_io_failed(io) ? -1 : 0;
}

int crypto_stream_salsa20_tweet_xor(nackle_t *io,
  const unsigned char *nonce,const unsigned char *key)
{
  assert(io);
  assert(nonce);
  assert(key);
  return nackle_stream(io,nonce,key,0,1);
}

int crypto_stream_salsa20_tweet(nackle_t *io,
  const unsigned char *nonce,const unsigned char *key)
{
  assert(io);
  assert(nonce);
  assert(key);
  return nackle_stream(io,nonce,key,0,0);
}

int crypto_stream_xsalsa20_tweet_xor(nackle_t *io,
  const unsigned char *nonce,const unsigned char *key)
{
  assert(io);
  assert(nonce);
  assert(key);
  return nackle_stream(io,nonce,key,1,1);
}

int crypto_stream_xsalsa20_tweet(nackle_t *io,
  const unsigned char *nonce,const unsigned char *key)
{
  assert(io);
  assert(nonce);
  assert(key);
  return nackle_stream(io,nonce,key,1,0);
}

int crypto_hashblocks_sha512_tweet(unsigned char *state,nackle_t *input)
{
  assert(state);
  assert(input);
  u8 block[128];
  if (!state || nackle_io_valid(input,1,0) < 0) return -1;
  for (;;) {
    size_t i;
    int ch;
    for (i = 0;i < sizeof(block);++i) {
      ch = nackle_get(input);
      if (ch == EOF) {
        if (input->error) return -1;
        if (i != 0) {
          input->error = 1;
          return -1;
        }
        return 0;
      }
      block[i] = (u8)ch;
    }
    crypto_hashblocks_buffered(state,block,sizeof(block));
  }
}

int crypto_hash_sha512_tweet(nackle_t *io)
{
  assert(io);
  nackle_sha512_t ctx;
  u8 block[256],digest[64];
  size_t used = 0;
  int ch;
  if (nackle_io_valid(io,1,1) < 0) return -1;
  nackle_sha512_init(&ctx);
  while ((ch = nackle_get(io)) != EOF) {
    block[used++] = (u8)ch;
    if (used == sizeof(block)) {
      if (nackle_sha512_update(&ctx,block,used) < 0) return -1;
      used = 0;
    }
  }
  if (nackle_io_failed(io) || nackle_sha512_update(&ctx,block,used) < 0)
    return -1;
  nackle_sha512_final(&ctx,digest);
  for (size_t i = 0;i < sizeof(digest);++i)
    if (nackle_put(io,digest[i]) == EOF) return -1;
  return 0;
}

int crypto_onetimeauth_poly1305_tweet(nackle_t *io,const unsigned char *key)
{
  assert(io);
  assert(key);
  nackle_poly1305_t ctx;
  u8 block[256],tag[16];
  size_t used = 0;
  int ch;
  if (nackle_io_valid(io,1,1) < 0 || !key)
    return -1;
  nackle_poly1305_init(&ctx,key);
  while ((ch = nackle_get(io)) != EOF) {
    block[used++] = (u8)ch;
    if (used == sizeof(block)) {
      nackle_poly1305_update(&ctx,block,used);
      used = 0;
    }
  }
  if (nackle_io_failed(io)) return -1;
  nackle_poly1305_update(&ctx,block,used);
  nackle_poly1305_final(&ctx,tag);
  for (size_t i = 0;i < sizeof(tag);++i)
    if (nackle_put(io,tag[i]) == EOF) return -1;
  return 0;
}

int crypto_onetimeauth_poly1305_tweet_verify(const unsigned char *authenticator,
  nackle_t *input,const unsigned char *key)
{
  assert(authenticator);
  assert(input);
  assert(key);
  nackle_poly1305_t ctx;
  u8 block[256],actual[16];
  size_t used = 0;
  int ch;
  if (!authenticator || nackle_io_valid(input,1,0) < 0 || !key) return -1;
  nackle_poly1305_init(&ctx,key);
  while ((ch = nackle_get(input)) != EOF) {
    block[used++] = (u8)ch;
    if (used == sizeof(block)) {
      nackle_poly1305_update(&ctx,block,used);
      used = 0;
    }
  }
  if (nackle_io_failed(input)) return -1;
  nackle_poly1305_update(&ctx,block,used);
  nackle_poly1305_final(&ctx,actual);
  return crypto_verify_16(authenticator,actual);
}

static int nackle_secretbox(nackle_t *io,const u8 nonce[24],
  const u8 key[32],int decrypt)
{
  assert(io);
  assert(nonce);
  assert(key);
  nackle_salsa20_t stream;
  nackle_poly1305_t poly;
  u8 poly_key[32],tag[16],pending[16],received_tag[16];
  size_t pending_len = 0,head = 0;
  int ch;
  if (nackle_io_valid(io,1,1) < 0 ||
      !nonce || !key) return -1;
  nackle_salsa20_init(&stream,nonce,key,1);
  for (size_t i = 0;i < sizeof(poly_key);++i) poly_key[i] = nackle_salsa20_next(&stream);
  nackle_poly1305_init(&poly,poly_key);
  if (!decrypt) {
    while ((ch = nackle_get(io)) != EOF) {
      u8 ciphertext = (u8)ch ^ nackle_salsa20_next(&stream);
      nackle_poly1305_update(&poly,&ciphertext,1);
      if (nackle_put(io,ciphertext) == EOF) return -1;
    }
    if (nackle_io_failed(io)) return -1;
    nackle_poly1305_final(&poly,tag);
    for (size_t i = 0;i < sizeof(tag);++i)
      if (nackle_put(io,tag[i]) == EOF) return -1;
    return 0;
  }

  while ((ch = nackle_get(io)) != EOF) {
    if (pending_len < sizeof(pending)) {
      pending[pending_len++] = (u8)ch;
      continue;
    }
    u8 ciphertext = pending[head];
    pending[head] = (u8)ch;
    head = (head + 1) % sizeof(pending);
    nackle_poly1305_update(&poly,&ciphertext,1);
    if (nackle_put(io,ciphertext ^ nackle_salsa20_next(&stream)) == EOF)
      return -1;
  }
  if (nackle_io_failed(io) || pending_len != sizeof(pending)) return -1;
  nackle_poly1305_final(&poly,tag);
  for (size_t i = 0;i < sizeof(tag);++i)
    received_tag[i] = pending[(head + i) % sizeof(pending)];
  return crypto_verify_16(tag,received_tag);
}

int crypto_secretbox_xsalsa20poly1305_tweet(nackle_t *io,
  const unsigned char *nonce,const unsigned char *key)
{
  assert(io);
  assert(nonce);
  assert(key);
  return nackle_secretbox(io,nonce,key,0);
}

int crypto_secretbox_xsalsa20poly1305_tweet_open(nackle_t *io,
  const unsigned char *nonce,const unsigned char *key)
{
  assert(io);
  assert(nonce);
  assert(key);
  return nackle_secretbox(io,nonce,key,1);
}

int crypto_box_curve25519xsalsa20poly1305_tweet_afternm(nackle_t *io,
  const unsigned char *nonce,const unsigned char *shared_key)
{
  assert(io);
  assert(nonce);
  assert(shared_key);
  return nackle_secretbox(io,nonce,shared_key,0);
}

int crypto_box_curve25519xsalsa20poly1305_tweet_open_afternm(nackle_t *io,
  const unsigned char *nonce,const unsigned char *shared_key)
{
  assert(io);
  assert(nonce);
  assert(shared_key);
  return nackle_secretbox(io,nonce,shared_key,1);
}

int crypto_box_curve25519xsalsa20poly1305_tweet(nackle_t *io,
  const unsigned char *nonce,const unsigned char *receiver_public_key,
  const unsigned char *sender_secret_key)
{
  assert(io);
  assert(nonce);
  assert(receiver_public_key);
  assert(sender_secret_key);
  u8 shared_key[32];
  if (crypto_box_curve25519xsalsa20poly1305_tweet_beforenm(shared_key,
      receiver_public_key,sender_secret_key) < 0) return -1;
  return nackle_secretbox(io,nonce,shared_key,0);
}

int crypto_box_curve25519xsalsa20poly1305_tweet_open(nackle_t *io,
  const unsigned char *nonce,const unsigned char *sender_public_key,
  const unsigned char *receiver_secret_key)
{
  assert(io);
  assert(nonce);
  assert(sender_public_key);
  assert(receiver_secret_key);
  u8 shared_key[32];
  if (crypto_box_curve25519xsalsa20poly1305_tweet_beforenm(shared_key,
      sender_public_key,receiver_secret_key) < 0) return -1;
  return nackle_secretbox(io,nonce,shared_key,1);
}

int crypto_sign_ed25519_tweet(nackle_t *io,
  const unsigned char *secret_key)
{
  assert(io);
  assert(secret_key);
  nackle_sha512_t hash;
  u8 digest[64],random_scalar[64],scalar[32];
  u8 encoded_r[32],encoded_s[32],expanded[64];
  i64 accum[64];
  gf public_point[4];
  int ch;
  if (nackle_io_valid(io,1,1) < 0 || !secret_key)
    return -1;

  randombytes(random_scalar,sizeof(random_scalar));
  reduce(random_scalar);
  memcpy(scalar,random_scalar,sizeof(scalar));
  scalarbase(public_point,scalar);
  pack(encoded_r,public_point);
  for (size_t i = 0;i < sizeof(encoded_r);++i)
    if (nackle_put(io,encoded_r[i]) == EOF) return -1;

  nackle_sha512_init(&hash);
  if (nackle_sha512_update(&hash,encoded_r,sizeof(encoded_r)) < 0 ||
      nackle_sha512_update(&hash,secret_key + 32,32) < 0) return -1;
  while ((ch = nackle_get(io)) != EOF) {
    u8 byte = (u8)ch;
    if (nackle_sha512_update(&hash,&byte,1) < 0 || nackle_put(io,byte) == EOF)
      return -1;
  }
  if (nackle_io_failed(io)) return -1;
  nackle_sha512_final(&hash,digest);
  reduce(digest);
  crypto_hash_buffered(expanded,secret_key,32);
  expanded[0] &= 248;
  expanded[31] &= 127;
  expanded[31] |= 64;
  memset(accum,0,sizeof(accum));
  for (int i = 0;i < 32;++i) accum[i] = random_scalar[i];
  for (int i = 0;i < 32;++i)
    for (int j = 0;j < 32;++j)
      accum[i+j] += (u64)digest[i] * expanded[j];
  modL(encoded_s,accum);
  for (size_t i = 0;i < sizeof(encoded_s);++i)
    if (nackle_put(io,encoded_s[i]) == EOF) return -1;
  return 0;
}

int crypto_sign_ed25519_tweet_open(nackle_t *io,
  const unsigned char *public_key)
{
  assert(io);
  assert(public_key);
  nackle_sha512_t hash;
  u8 encoded_r[32],encoded_s[32],digest[64],check[32];
  u8 window[32];
  gf p[4],q[4];
  size_t held = 0,head = 0;
  int ch;
  if (nackle_io_valid(io,1,1) < 0 || !public_key)
    return -1;
  for (size_t i = 0;i < sizeof(encoded_r);++i) {
    ch = nackle_get(io);
    if (ch == EOF) return -1;
    encoded_r[i] = (u8)ch;
  }
  nackle_sha512_init(&hash);
  if (nackle_sha512_update(&hash,encoded_r,sizeof(encoded_r)) < 0 ||
      nackle_sha512_update(&hash,public_key,32) < 0) return -1;

  while ((ch = nackle_get(io)) != EOF) {
    if (held < sizeof(window)) {
      window[held++] = (u8)ch;
      continue;
    }
    u8 message_byte = window[head];
    window[head] = (u8)ch;
    head = (head + 1) % sizeof(window);
    if (nackle_sha512_update(&hash,&message_byte,1) < 0 ||
        nackle_put(io,message_byte) == EOF) return -1;
  }
  if (nackle_io_failed(io) || held != sizeof(window)) return -1;
  for (size_t i = 0;i < sizeof(encoded_s);++i)
    encoded_s[i] = window[(head + i) % sizeof(window)];

  nackle_sha512_final(&hash,digest);
  reduce(digest);
  if (unpackneg(q,public_key) < 0) return -1;
  scalarmult(p,q,digest);
  scalarbase(q,encoded_s);
  add(p,q);
  pack(check,p);
  return crypto_verify_32(encoded_r,check);
}

static void nackle_increment_nonce(unsigned char nonce[crypto_box_NONCEBYTES])
{
  assert(nonce);
  unsigned int carry = 1;
  for (int i = 0;i < 8;++i) {
    unsigned int value = nonce[i] + carry;
    nonce[i] = (unsigned char)(value & 255);
    carry = value >> 8;
  }
}

int nackle_encrypt(nackle_t *io,
  const unsigned char *nonce,const unsigned char *public_key,
  const unsigned char *secret_key)
{
  assert(io);
  assert(nonce);
  assert(public_key);
  assert(secret_key);
  unsigned char chunk_nonce[crypto_box_NONCEBYTES];
  unsigned char chunk[NACKLE_STREAM_CHUNKBYTES];
  int emitted = 0;
  int ch;
  if (nackle_io_valid(io,1,1) < 0 ||
      !nonce || !public_key || !secret_key) return -1;
  memcpy(chunk_nonce,nonce,crypto_box_NONCEBYTES);
  for (int i = 0;i < crypto_box_NONCEBYTES;++i)
    if (nackle_put(io,chunk_nonce[i]) == EOF) return -1;
  for (;;) {
    int chunk_len = 0;
    while (chunk_len < NACKLE_STREAM_CHUNKBYTES) {
      ch = nackle_get(io);
      if (ch == EOF) break;
      chunk[chunk_len++] = (unsigned char)ch;
    }
    if (nackle_io_failed(io)) return -1;
    if (chunk_len == 0 && emitted) return 0;
    u64 padded_len = crypto_box_ZEROBYTES + (u64)chunk_len;
    u8 padded[NACKLE_STREAM_CHUNKBYTES + crypto_box_ZEROBYTES] = {0};
    u8 ciphertext[NACKLE_STREAM_CHUNKBYTES + crypto_box_ZEROBYTES] = {0};
    memcpy(padded + crypto_box_ZEROBYTES,chunk,(size_t)chunk_len);
    if (crypto_box_buffered(ciphertext,padded,padded_len,chunk_nonce,
        public_key,secret_key) < 0) return -1;
    if (nackle_put(io,chunk_len & 255) == EOF ||
        nackle_put(io,(chunk_len >> 8) & 255) == EOF) return -1;
    for (size_t i = crypto_box_BOXZEROBYTES;i < (size_t)padded_len;++i)
      if (nackle_put(io,ciphertext[i]) == EOF) return -1;
    emitted = 1;
    nackle_increment_nonce(chunk_nonce);
    if (chunk_len == 0) return 0;
  }
}

int nackle_decrypt(nackle_t *io,
  const unsigned char *public_key,const unsigned char *secret_key)
{
  assert(io);
  assert(public_key);
  assert(secret_key);
  unsigned char nonce[crypto_box_NONCEBYTES];
  int ch;
  int seen_record = 0;
  if (nackle_io_valid(io,1,1) < 0 ||
      !public_key || !secret_key) return -1;
  for (int i = 0;i < crypto_box_NONCEBYTES;++i) {
    ch = nackle_get(io);
    if (ch == EOF) return -1;
    nonce[i] = (unsigned char)ch;
  }
  for (;;) {
    ch = nackle_get(io);
    if (ch == EOF)
      return nackle_io_failed(io) || !seen_record ? -1 : 0;
    int chunk_len = ch;
    ch = nackle_get(io);
    if (ch == EOF) return -1;
    chunk_len |= ch << 8;
    if (chunk_len < 0 || chunk_len > NACKLE_STREAM_CHUNKBYTES) return -1;
    size_t padded_len = (size_t)chunk_len + crypto_box_ZEROBYTES;
    u8 ciphertext[NACKLE_STREAM_CHUNKBYTES + crypto_box_ZEROBYTES] = {0};
    u8 message[NACKLE_STREAM_CHUNKBYTES + crypto_box_ZEROBYTES] = {0};
    size_t body_len = padded_len - crypto_box_BOXZEROBYTES;
    for (size_t i = 0;i < body_len;++i) {
      ch = nackle_get(io);
      if (ch == EOF) return -1;
      ciphertext[crypto_box_BOXZEROBYTES + i] = (u8)ch;
    }
    if (crypto_box_open_buffered(message,ciphertext,padded_len,nonce,
        public_key,secret_key) < 0) return -1;
    seen_record = 1;
    for (int i = 0;i < chunk_len;++i)
      if (nackle_put(io,message[crypto_box_ZEROBYTES + i]) == EOF) return -1;
    nackle_increment_nonce(nonce);
  }
}

