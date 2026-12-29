#include "SSLCert.hpp"

#include <mbedtls/version.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/md.h>
#if MBEDTLS_VERSION_MAJOR >= 3
#include <psa/crypto.h>
#else
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/rsa.h>
#include <mbedtls/x509.h>
#include <mbedtls/x509_csr.h>
#endif
#include <cstring>

namespace httpsserver {

// Size of the temporary buffer used for DER-encoded keys and certificates.
// A 4096 bit RSA private key in PKCS#1 form takes about 2.3 kB, so 4 kB is a
// comfortable upper bound for all supported key sizes.
#define HTTPS_SERVER_DER_BUFFER_SIZE 4096

SSLCert::SSLCert(unsigned char * certData, uint16_t certLength, unsigned char * pkData, uint16_t pkLength):
  _certLength(certLength),
  _certData(certData),
  _pkLength(pkLength),
  _pkData(pkData) {

}

SSLCert::~SSLCert() {
  // TODO Auto-generated destructor stub
}


uint16_t SSLCert::getCertLength() {
  return _certLength;
}

uint16_t SSLCert::getPKLength() {
  return _pkLength;
}

unsigned char * SSLCert::getCertData() {
  return _certData;
}

unsigned char * SSLCert::getPKData() {
  return _pkData;
}

void SSLCert::setPK(unsigned char * pkData, uint16_t length) {
  _pkData = pkData;
  _pkLength = length;
}

void SSLCert::setCert(unsigned char * certData, uint16_t length) {
  _certData = certData;
  _certLength = length;
}

void SSLCert::clear() {
  if (_certData != NULL) {
    for(uint16_t i = 0; i < _certLength; i++) _certData[i]=0;
    delete[] _certData;
    _certData = NULL;
  }
  _certLength = 0;

  if (_pkData != NULL) {
    for(uint16_t i = 0; i < _pkLength; i++) _pkData[i] = 0;
    delete[] _pkData;
    _pkData = NULL;
  }
  _pkLength = 0;
}

#ifndef HTTPS_DISABLE_SELFSIGNING

#if MBEDTLS_VERSION_MAJOR >= 4 && !defined(PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_GENERATE)
#error "This Mbed TLS build does not support PSA RSA key pair generation. Enable CONFIG_MBEDTLS_RSA_C or build with -DHTTPS_DISABLE_SELFSIGNING."
#endif

#if MBEDTLS_VERSION_MAJOR >= 3

/**
 * Function to create the key for a self-signed certificate.
 *
 * Writes private key as DER in certCtx
 *
 * Mbed TLS 3.x/4.x: key generation and PKCS#1 RSAPrivateKey DER export are
 * shared through PSA Crypto. Mbed TLS 2.x keeps the legacy implementation.
 */
static int gen_key(SSLCert &certCtx, SSLKeySize keySize) {
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_RSA_KEY_PAIR);
  psa_set_key_bits(&attributes, static_cast<size_t>(keySize));
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&attributes, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_ANY_HASH));

  psa_key_id_t keyId = 0;
  psa_status_t status = psa_generate_key(&attributes, &keyId);
  psa_reset_key_attributes(&attributes);
  if (status != PSA_SUCCESS) {
    return HTTPS_SERVER_ERROR_KEYGEN_GEN_PK;
  }

  // Allocate the space on the heap, as stack size is quite limited
  unsigned char * output_buf = new unsigned char[HTTPS_SERVER_DER_BUFFER_SIZE];
  if (output_buf == NULL) {
    psa_destroy_key(keyId);
    return HTTPS_SERVER_ERROR_KEY_OUT_OF_MEM;
  }
  memset(output_buf, 0, HTTPS_SERVER_DER_BUFFER_SIZE);

  size_t pkLength = 0;
  status = psa_export_key(keyId, output_buf, HTTPS_SERVER_DER_BUFFER_SIZE, &pkLength);
  psa_destroy_key(keyId);
  if (status != PSA_SUCCESS) {
    delete[] output_buf;
    return HTTPS_SERVER_ERROR_KEY_WRITE_PK;
  }

  // Copy the key into a new, fitting space on the heap
  unsigned char * output_pk = new unsigned char[pkLength];
  if (output_pk == NULL) {
    delete[] output_buf;
    return HTTPS_SERVER_ERROR_KEY_OUT_OF_MEM;
  }
  memcpy(output_pk, output_buf, pkLength);

  // Clean up the temporary buffer and set the private key in the context
  delete[] output_buf;
  certCtx.setPK(output_pk, static_cast<uint16_t>(pkLength));

  return 0;
}

#else

/**
 * Function to create the key for a self-signed certificate.
 * 
 * Writes private key as DER in certCtx
 * 
 * Based on programs/pkey/gen_key.c
 */
static int gen_key(SSLCert &certCtx, SSLKeySize keySize) {

  // Initialize the entropy source
  mbedtls_entropy_context entropy;
  mbedtls_entropy_init( &entropy );

  // Initialize the RNG
  mbedtls_ctr_drbg_context ctr_drbg;
  mbedtls_ctr_drbg_init( &ctr_drbg );
  int rngRes = mbedtls_ctr_drbg_seed(
    &ctr_drbg, mbedtls_entropy_func, &entropy,
    NULL, 0
  );
  if (rngRes != 0) {
    mbedtls_entropy_free( &entropy );
    return HTTPS_SERVER_ERROR_KEYGEN_RNG;
  }

  // Initialize the private key
  mbedtls_pk_context key;
  mbedtls_pk_init( &key );
  int resPkSetup = mbedtls_pk_setup( &key, mbedtls_pk_info_from_type( MBEDTLS_PK_RSA ) );
  if ( resPkSetup != 0) {
    mbedtls_ctr_drbg_free( &ctr_drbg );
    mbedtls_entropy_free( &entropy );
    return HTTPS_SERVER_ERROR_KEYGEN_SETUP_PK;
  }

  // Actual key generation 
  int resPkGen = mbedtls_rsa_gen_key(
    mbedtls_pk_rsa( key ),
    mbedtls_ctr_drbg_random,
    &ctr_drbg,
    keySize,
    65537
  );
  if ( resPkGen != 0) {
    mbedtls_pk_free( &key );
    mbedtls_ctr_drbg_free( &ctr_drbg );
    mbedtls_entropy_free( &entropy );
    return HTTPS_SERVER_ERROR_KEYGEN_GEN_PK;
  }

  // Free the entropy source and the RNG as they are no longer needed
  mbedtls_ctr_drbg_free( &ctr_drbg );
  mbedtls_entropy_free( &entropy );

  // Allocate the space on the heap, as stack size is quite limited
  unsigned char * output_buf = new unsigned char[HTTPS_SERVER_DER_BUFFER_SIZE];
  if (output_buf == NULL) {
    mbedtls_pk_free( &key );
    return HTTPS_SERVER_ERROR_KEY_OUT_OF_MEM;
  }
  memset(output_buf, 0, HTTPS_SERVER_DER_BUFFER_SIZE);

  // Write the key to the temporary buffer and determine its length
  int resPkWrite = mbedtls_pk_write_key_der( &key, output_buf, HTTPS_SERVER_DER_BUFFER_SIZE );
  if (resPkWrite < 0) {
    delete[] output_buf;
    mbedtls_pk_free( &key );
    return HTTPS_SERVER_ERROR_KEY_WRITE_PK;
  }
  size_t pkLength = resPkWrite;
  unsigned char *pkOffset = output_buf + sizeof(unsigned char) * HTTPS_SERVER_DER_BUFFER_SIZE - pkLength;

  // Copy the key into a new, fitting space on the heap
  unsigned char * output_pk = new unsigned char[pkLength];
  if (output_pk == NULL) {
    delete[] output_buf;
    mbedtls_pk_free( &key );
    return HTTPS_SERVER_ERROR_KEY_WRITE_PK;
  }
  memcpy(output_pk, pkOffset, pkLength);

  // Clean up the temporary buffer and clear the key context
  delete[] output_buf;
  mbedtls_pk_free( &key );

  // Set the private key in the context
  certCtx.setPK(output_pk, pkLength);

  return 0;
}

#endif // MBEDTLS_VERSION_MAJOR >= 3

#if MBEDTLS_VERSION_MAJOR >= 3

#if MBEDTLS_VERSION_MAJOR == 3
static int sslCertPsaRandom(void *, unsigned char *output, size_t length) {
  return psa_generate_random(output, length) == PSA_SUCCESS ? 0 : -1;
}
#endif

/**
 * Function to generate the X509 certificate data for a private key
 *
 * Writes certificate in certCtx
 *
 * Mbed TLS 3.x/4.x share this implementation. Only the RNG callback signature
 * differences in the PK and X.509 APIs require local version branches.
 */
static int cert_write(SSLCert &certCtx, std::string dn, std::string validityFrom, std::string validityTo) {
  int funcRes = 0;
  int stepRes = 0;

  mbedtls_pk_context key;
  mbedtls_x509write_cert crt;
  unsigned char * primary_buffer = NULL;

  // Make a C-friendly version of the distinguished name
  char dn_cstr[dn.length()+1];
  strcpy(dn_cstr, dn.c_str());

  mbedtls_pk_init( &key );
#if MBEDTLS_VERSION_MAJOR == 3
  stepRes = mbedtls_pk_parse_key( &key, certCtx.getPKData(), certCtx.getPKLength(), NULL, 0,
                                  sslCertPsaRandom, NULL );
#else
  stepRes = mbedtls_pk_parse_key( &key, certCtx.getPKData(), certCtx.getPKLength(), NULL, 0 );
#endif
  if (stepRes != 0) {
    mbedtls_pk_free(&key);
    return HTTPS_SERVER_ERROR_CERTGEN_READKEY;
  }

  // Start configuring the certificate
  mbedtls_x509write_crt_init( &crt );

  do {
    // Set version and hash algorithm
    mbedtls_x509write_crt_set_version( &crt, MBEDTLS_X509_CRT_VERSION_3 );
    mbedtls_x509write_crt_set_md_alg( &crt, MBEDTLS_MD_SHA256 );

    // Set the keys (same key as we self-sign)
    mbedtls_x509write_crt_set_subject_key( &crt, &key );
    mbedtls_x509write_crt_set_issuer_key( &crt, &key );

    // Set issuer and subject (same, as we self-sign)
    stepRes = mbedtls_x509write_crt_set_subject_name( &crt, dn_cstr );
    if (stepRes != 0) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_NAME;
      break;
    }
    stepRes = mbedtls_x509write_crt_set_issuer_name( &crt, dn_cstr );
    if (stepRes != 0) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_NAME;
      break;
    }

    // Set the validity of the certificate.
    stepRes = mbedtls_x509write_crt_set_validity( &crt, validityFrom.c_str(), validityTo.c_str());
    if (stepRes != 0) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_VALIDITY;
      break;
    }

    // Make this a CA certificate
    stepRes = mbedtls_x509write_crt_set_basic_constraints( &crt, 1, 0 );
    if (stepRes != 0) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_VALIDITY;
      break;
    }

    // Generate a random serial number
    unsigned char serial_bytes[10];
    if (psa_generate_random( serial_bytes, sizeof(serial_bytes) ) != PSA_SUCCESS) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_SERIAL;
      break;
    }
    stepRes = mbedtls_x509write_crt_set_serial_raw( &crt, serial_bytes, sizeof(serial_bytes) );
    if (stepRes != 0) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_SERIAL;
      break;
    }

    // Create buffer to write the certificate
    primary_buffer = new unsigned char[HTTPS_SERVER_DER_BUFFER_SIZE];
    if (primary_buffer == NULL) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_OUT_OF_MEM;
      break;
    }

    // Write the actual certificate
#if MBEDTLS_VERSION_MAJOR >= 4
    stepRes = mbedtls_x509write_crt_der(&crt, primary_buffer, HTTPS_SERVER_DER_BUFFER_SIZE);
#else
    stepRes = mbedtls_x509write_crt_der(&crt, primary_buffer, HTTPS_SERVER_DER_BUFFER_SIZE,
                                        sslCertPsaRandom, NULL);
#endif
    if (stepRes < 0) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_WRITE;
      break;
    }

    // Create a matching buffer
    size_t certLength = static_cast<size_t>(stepRes);
    unsigned char *certOffset = primary_buffer + HTTPS_SERVER_DER_BUFFER_SIZE - certLength;

    // Copy the cert into a new, fitting space on the heap
    unsigned char * output_buffer = new unsigned char[certLength];
    if (output_buffer == NULL) {
      funcRes = HTTPS_SERVER_ERROR_CERTGEN_OUT_OF_MEM;
      break;
    }
    memcpy(output_buffer, certOffset, certLength);

    // Configure the cert in the context
    certCtx.setCert(output_buffer, static_cast<uint16_t>(certLength));
  } while (false);

  delete[] primary_buffer;
  mbedtls_x509write_crt_free( &crt );
  mbedtls_pk_free(&key);

  return funcRes;
}

#else

/**
 * Function to generate the X509 certificate data for a private key
 * 
 * Writes certificate in certCtx
 *
 * Based on programs/x509/cert_write.c
 */
static int cert_write(SSLCert &certCtx, std::string dn, std::string validityFrom, std::string validityTo) {
  int funcRes = 0;
  int stepRes = 0;

  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr_drbg;
  mbedtls_pk_context key;
  mbedtls_x509write_cert crt;
  mbedtls_mpi serial;
  unsigned char * primary_buffer;
  unsigned char *certOffset;
  unsigned char * output_buffer;
  size_t certLength;

  // Make a C-friendly version of the distinguished name
  char dn_cstr[dn.length()+1];
  strcpy(dn_cstr, dn.c_str());

  // Initialize the entropy source
  mbedtls_entropy_init( &entropy );

  // Initialize the RNG
  mbedtls_ctr_drbg_init( &ctr_drbg );
  stepRes = mbedtls_ctr_drbg_seed( &ctr_drbg, mbedtls_entropy_func, &entropy, NULL, 0 );
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_RNG;
    goto error_after_entropy;
  }

  mbedtls_pk_init( &key );

  stepRes = mbedtls_pk_parse_key( &key, certCtx.getPKData(), certCtx.getPKLength(), NULL, 0 );
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_READKEY;
    goto error_after_key;
  }

  // Start configuring the certificate
  mbedtls_x509write_crt_init( &crt );
  // Set version and hash algorithm
  mbedtls_x509write_crt_set_version( &crt, MBEDTLS_X509_CRT_VERSION_3 );
  mbedtls_x509write_crt_set_md_alg( &crt, MBEDTLS_MD_SHA256 );

  // Set the keys (same key as we self-sign)
  mbedtls_x509write_crt_set_subject_key( &crt, &key );
  mbedtls_x509write_crt_set_issuer_key( &crt, &key );

  // Set issuer and subject (same, as we self-sign)
  stepRes = mbedtls_x509write_crt_set_subject_name( &crt, dn_cstr );
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_NAME;
    goto error_after_cert;
  }
  stepRes = mbedtls_x509write_crt_set_issuer_name( &crt, dn_cstr );
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_NAME;
    goto error_after_cert;
  }

  // Set the validity of the certificate. At the moment, it's fixed from 2019 to end of 2029.
  stepRes = mbedtls_x509write_crt_set_validity( &crt, validityFrom.c_str(), validityTo.c_str());
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_VALIDITY;
    goto error_after_cert;
  }

  // Make this a CA certificate
  stepRes = mbedtls_x509write_crt_set_basic_constraints( &crt, 1, 0 );
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_VALIDITY;
    goto error_after_cert;
  }

  // generate random serial number
  mbedtls_mpi_init( &serial );
  stepRes = mbedtls_mpi_fill_random( &serial, 10, mbedtls_ctr_drbg_random, &ctr_drbg );
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_SERIAL;
    goto error_after_cert_serial;
  }
  stepRes = mbedtls_x509write_crt_set_serial( &crt, &serial );
  if (stepRes != 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_SERIAL;
    goto error_after_cert_serial;
  }

  // Create buffer to write the certificate
  primary_buffer = new unsigned char[HTTPS_SERVER_DER_BUFFER_SIZE];
  if (primary_buffer == NULL) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_OUT_OF_MEM;
    goto error_after_cert_serial;
  }

  // Write the actual certificate
  stepRes = mbedtls_x509write_crt_der(&crt, primary_buffer, HTTPS_SERVER_DER_BUFFER_SIZE, mbedtls_ctr_drbg_random, &ctr_drbg );
  if (stepRes < 0) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_WRITE;
    goto error_after_primary_buffer;
  }

  // Create a matching buffer
  certLength = stepRes;
  certOffset = primary_buffer + sizeof(unsigned char) * HTTPS_SERVER_DER_BUFFER_SIZE - certLength;

  // Copy the cert into a new, fitting space on the heap
  output_buffer = new unsigned char[certLength];
  if (output_buffer == NULL) {
    funcRes = HTTPS_SERVER_ERROR_CERTGEN_OUT_OF_MEM;
    goto error_after_primary_buffer;
  }
  memcpy(output_buffer, certOffset, certLength);

  // Configure the cert in the context
  certCtx.setCert(output_buffer, certLength);

  // Run through the cleanup process
error_after_primary_buffer:
  delete[] primary_buffer;

error_after_cert_serial:
  mbedtls_mpi_free( &serial );

error_after_cert:
  mbedtls_x509write_crt_free( &crt );

error_after_key:
  mbedtls_pk_free(&key);

error_after_entropy:
  mbedtls_ctr_drbg_free( &ctr_drbg );
  mbedtls_entropy_free( &entropy );
  return funcRes;
}

#endif // MBEDTLS_VERSION_MAJOR >= 3

int createSelfSignedCert(SSLCert &certCtx, SSLKeySize keySize, std::string dn, std::string validFrom, std::string validUntil) {

#if MBEDTLS_VERSION_MAJOR >= 3
  // ESP-IDF initializes PSA during system startup, but calling it again is
  // idempotent and makes the library independent of the initialization order.
  if (psa_crypto_init() != PSA_SUCCESS) {
    return HTTPS_SERVER_ERROR_KEYGEN_RNG;
  }
#endif

  // Add the private key
  int keyRes = gen_key(certCtx, keySize);
  if (keyRes != 0) {
    // Key-generation failed, return the failure code
    return keyRes;
  }

  // Add the self-signed certificate
  int certRes = cert_write(certCtx, dn, validFrom, validUntil);
  if (certRes != 0) {
    // gen_key() allocated this private key; erase and release it on failure.
    unsigned char *pkData = certCtx.getPKData();
    const uint16_t pkLength = certCtx.getPKLength();
    if (pkData != NULL) {
      for (uint16_t i = 0; i < pkLength; ++i) pkData[i] = 0;
      delete[] pkData;
    }
    certCtx.setPK(NULL, 0);
    return certRes;
  }

  // If all went well, return 0
  return 0;
}

#endif // !HTTPS_DISABLE_SELFSIGNING

} /* namespace httpsserver */
