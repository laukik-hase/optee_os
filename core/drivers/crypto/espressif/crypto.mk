# CFG_ESP32S31_CRYPTO_DRIVER, when enabled, embeds
#       ESP32-S31 HW cryptographic support and OP-TEE Crypto Driver.
# CFG_ESP32S31_SHA, when enabled, embeds
#       ESP32-S31 SHA accelerator support,
#       HASH Crypto Driver.
# CFG_ESP32S31_AES, when enabled, embeds
#       ESP32-S31 AES accelerator support,
#       CIPHER Crypto Driver.
# CFG_ESP32S31_ECDSA, when enabled, embeds
#       ESP32-S31 ECDSA accelerator support (P-192/256/384, software keys),
#       ECC Crypto Driver.

ifeq ($(CFG_ESP32S31_CRYPTO_DRIVER),y)

$(call force,CFG_CRYPTO_DRIVER,y)
CFG_CRYPTO_DRIVER_DEBUG ?= 0

ifeq ($(CFG_ESP32S31_SHA),y)
$(call force,CFG_CRYPTO_DRV_HASH,y,Mandated by CFG_ESP32S31_SHA)
endif

ifeq ($(CFG_ESP32S31_AES),y)
$(call force,CFG_CRYPTO_DRV_CIPHER,y,Mandated by CFG_ESP32S31_AES)
endif

ifeq ($(CFG_ESP32S31_ECDSA),y)
$(call force,CFG_CRYPTO_DRV_ACIPHER,y,Mandated by CFG_ESP32S31_ECDSA)
$(call force,CFG_CRYPTO_DRV_ECC,y,Mandated by CFG_ESP32S31_ECDSA)
endif

endif # CFG_ESP32S31_CRYPTO_DRIVER
