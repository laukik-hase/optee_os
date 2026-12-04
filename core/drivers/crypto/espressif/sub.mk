srcs-y += esp32s31_crypto.c
srcs-$(CFG_ESP32S31_SHA) += esp32s31_sha.c
srcs-$(CFG_ESP32S31_AES) += esp32s31_aes.c
srcs-$(CFG_ESP32S31_HMAC) += esp32s31_hmac.c
srcs-$(CFG_ESP32S31_ECDSA) += esp32s31_ecdsa.c
