#ifndef PQMAGIC_CONFIG_H
#define PQMAGIC_CONFIG_H

#define PQMAGIC_VERSION_MAJOR 1
#define PQMAGIC_VERSION_MINOR 0
#define PQMAGIC_VERSION_PATCH 0
#define PQMAGIC_VERSION_STRING "1.0.0"

#define GLOBAL_NAMESPACE(s) pqmagic_global_##s 

#if defined(_WIN32) || defined(_WIN64)
    #define PQMAGIC_EXPORT __declspec(dllexport)
#else
    #define PQMAGIC_EXPORT
#endif

#endif
