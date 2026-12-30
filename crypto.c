#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) abort(); } while(0)
typedef unsigned char byte;
static EVP_PKEY *keys[2];
static byte secret[32];
void setup(void){
    keys[0]=EVP_PKEY_Q_keygen(NULL,NULL,"ED25519");
    keys[1]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");
    CHECK(keys[0] && keys[1] && RAND_bytes(secret,32)==1);
}
void digest(const byte *p,size_t n,byte *out){
    CHECK(EVP_Digest(p,n,out,NULL,EVP_sha256(),NULL)==1);
}
size_t signature(int alg,const byte *p,size_t n,byte *out){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    size_t len=80;
    CHECK(ctx && EVP_DigestSignInit(ctx,NULL,alg?EVP_sha256():NULL,NULL,keys[alg])==1);
    CHECK(EVP_DigestSign(ctx,out,&len,p,n)==1);
    EVP_MD_CTX_free(ctx);
    return len;
}
int verify_sig(int alg,const byte *p,size_t n,const byte *sig,size_t len){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestVerifyInit(ctx,NULL,alg?EVP_sha256():NULL,NULL,keys[alg])==1);
    int ok=EVP_DigestVerify(ctx,sig,len,p,n);
    EVP_MD_CTX_free(ctx);
    return ok==1;
}
int crypt_local(const byte *secret,int alg,int enc,const byte *iv,const byte *p,int n,byte *out,byte *tag){
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    int len,end;
    CHECK(ctx && EVP_CipherInit_ex(ctx,alg?EVP_chacha20_poly1305():EVP_aes_256_gcm(),NULL,secret,iv,enc)==1);
    if(!enc) CHECK(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_SET_TAG,16,tag)==1);
    CHECK(EVP_CipherUpdate(ctx,out,&len,p,n)==1);
    int ok=EVP_CipherFinal_ex(ctx,out+len,&end);
    if(enc) CHECK(ok==1 && EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,tag)==1);
    if(ok==1) CHECK(len+end==n);
    EVP_CIPHER_CTX_free(ctx);
    return ok==1;
}


int crypt_batch(int alg,int enc,const byte *iv,const byte *p,int n,byte *out,byte *tag){
    return crypt_local(secret,alg,enc,iv,p,n,out,tag);
}
// Independent per-device keys for the protocol simulator.
void random_bytes(byte *p,int n){ CHECK(RAND_bytes(p,n)==1); }
void ed_sign(const byte *seed,const byte *msg,size_t n,byte *sig,byte *pk){
    EVP_PKEY *k=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,NULL,seed,32);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    size_t len=32;
    CHECK(k && ctx && EVP_PKEY_get_raw_public_key(k,pk,&len)==1 && len==32);
    len=64;
    CHECK(EVP_DigestSignInit(ctx,NULL,NULL,NULL,k)==1);
    CHECK(EVP_DigestSign(ctx,sig,&len,msg,n)==1 && len==64);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(k);
}
int ed_check(const byte *pk,const byte *msg,size_t n,const byte *sig){
    EVP_PKEY *k=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,pk,32);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    CHECK(k && ctx && EVP_DigestVerifyInit(ctx,NULL,NULL,NULL,k)==1);
    int ok=EVP_DigestVerify(ctx,sig,64,msg,n);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(k);
    return ok==1;
}
