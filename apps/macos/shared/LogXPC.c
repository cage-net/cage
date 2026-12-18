#include <dispatch/dispatch.h>
#include <os/log.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

// Service name varies with extension version: the old launchd job keeps holding the old name until reboot, preventing the new version from registering the same name.
static const char *service_name;

#ifdef CAGE_EXTENSION

#include <Security/Security.h>
#include "../extension/ProxyFFI.h"

static dispatch_queue_t log_queue;
static xpc_connection_t listener;
static xpc_connection_t peers[8];

static bool can_manage_authorizations(xpc_object_t message) {
    static SecRequirementRef requirement;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        CFURLRef url = CFURLCreateWithFileSystemPath(
            NULL, CFSTR("/Applications/Cage.app"), kCFURLPOSIXPathStyle, true);
        if (!url) return;
        SecStaticCodeRef installed = NULL;
        if (SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &installed) == errSecSuccess) {
            SecCodeCopyDesignatedRequirement(installed, kSecCSDefaultFlags, &requirement);
            CFRelease(installed);
        }
        CFRelease(url);
    });
    if (!requirement) return false;
    SecCodeRef sender = NULL;
    if (SecCodeCreateWithXPCMessage(message, kSecCSDefaultFlags, &sender) != errSecSuccess) {
        return false;
    }
    bool valid = SecCodeCheckValidity(sender, kSecCSDefaultFlags, requirement) == errSecSuccess;
    CFRelease(sender);
    return valid;
}

void log_start_listener(const char *name) {
    if (!name || !*name) return;
    service_name = strdup(name);
    log_queue = dispatch_queue_create("rs.cage.log-xpc", DISPATCH_QUEUE_SERIAL);
    listener = xpc_connection_create_mach_service(
        service_name, log_queue, XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!listener) {
        os_log_error(OS_LOG_DEFAULT, "Cage log XPC listener unavailable");
        return;
    }
    xpc_connection_set_event_handler(listener, ^(xpc_object_t incoming) {
        if (xpc_get_type(incoming) != XPC_TYPE_CONNECTION) return;
        xpc_connection_t peer = (xpc_connection_t)incoming;
        __block int subscribed_slot = -1;
        xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
            xpc_type_t type = xpc_get_type(event);
            if (type == XPC_TYPE_DICTIONARY) {
                if (xpc_dictionary_get_bool(event, "subscribe")) {
                    for (int index = 0; index < 8; index++) {
                        if (!peers[index]) {
                            peers[index] = xpc_retain(peer);
                            subscribed_slot = index;
                            break;
                        }
                    }
                    return;
                }
                const char *action = xpc_dictionary_get_string(event, "action");
                if (action && strcmp(action, "import-geo") == 0) {
                    xpc_object_t reply = xpc_dictionary_create_reply(event);
                    if (!reply) return;
                    const char *name = xpc_dictionary_get_string(event, "name");
                    int fd = name && can_manage_authorizations(event)
                        ? xpc_dictionary_dup_fd(event, "file") : -1;
                    if (fd < 0) {
                        xpc_dictionary_set_string(reply, "response", "Unable to import geo data into the network extension.");
                        xpc_connection_send_message(peer, reply);
                        xpc_release(reply);
                        return;
                    }
                    xpc_retain(event);
                    xpc_retain(peer);
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                        char *error = geo_import_fd((const uint8_t *)name, strlen(name), fd);
                        close(fd);
                        xpc_dictionary_set_string(reply, "response", error ? error : "");
                        if (error) free_string(error);
                        xpc_connection_send_message(peer, reply);
                        xpc_release(reply);
                        xpc_release(peer);
                        xpc_release(event);
                    });
                    return;
                }
                bool approval = action && strcmp(action, "manage-authorizations") == 0;
                if (action && (approval || strcmp(action, "runtime") == 0)) {
                    xpc_object_t reply = xpc_dictionary_create_reply(event);
                    if (!reply) return;
                    size_t length = 0;
                    const uint8_t *bytes = xpc_dictionary_get_data(event, "request", &length);
                    uint8_t *request = bytes && length > 0 ? malloc(length) : NULL;
                    if (request) memcpy(request, bytes, length);
                    bool authorized = approval && can_manage_authorizations(event);
                    xpc_retain(peer);
                    // Control requests may block waiting for interception rule updates; keep them off the log queue.
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                        char *response = request ? runtime_handle(request, length, authorized) : NULL;
                        free(request);
                        if (response) {
                            xpc_dictionary_set_string(reply, "response", response);
                            free_string(response);
                        }
                        xpc_connection_send_message(peer, reply);
                        xpc_release(reply);
                        xpc_release(peer);
                    });
                }
            } else if (type == XPC_TYPE_ERROR) {
                if (subscribed_slot >= 0 && peers[subscribed_slot] == peer) {
                    peers[subscribed_slot] = NULL;
                    xpc_release(peer);
                    subscribed_slot = -1;
                }
            }
        });
        xpc_connection_resume(peer);
    });
    xpc_connection_resume(listener);
}

void log_publish(const uint8_t *bytes, size_t length) {
    if (!log_queue || !bytes || length == 0 || length > 8192) return;
    uint8_t *copy = malloc(length);
    if (!copy) return;
    memcpy(copy, bytes, length);
    dispatch_async(log_queue, ^{
        xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_data(message, "event", copy, length);
        free(copy);
        for (int index = 0; index < 8; index++) {
            if (peers[index]) xpc_connection_send_message(peers[index], message);
        }
        xpc_release(message);
    });
}

#else

typedef void (*log_callback)(const uint8_t *, size_t, void *);
static dispatch_queue_t client_queue;
static xpc_connection_t connection;
static log_callback callback;
static void *callback_context;

static void connect_to_extension(void) {
    connection = xpc_connection_create_mach_service(
        service_name, client_queue, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    if (!connection) {
        os_log_error(OS_LOG_DEFAULT, "Cage log XPC connection unavailable");
        return;
    }
    xpc_connection_t current = connection;
    xpc_connection_set_event_handler(current, ^(xpc_object_t event) {
        xpc_type_t type = xpc_get_type(event);
        if (type == XPC_TYPE_DICTIONARY) {
            size_t length = 0;
            const uint8_t *bytes = xpc_dictionary_get_data(event, "event", &length);
            if (callback && bytes) callback(bytes, length, callback_context);
        } else if (type == XPC_TYPE_ERROR && connection == current) {
            os_log_error(OS_LOG_DEFAULT, "Cage log XPC connection interrupted");
            connection = NULL;
            xpc_release(current);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), client_queue, ^{
                connect_to_extension();
            });
        }
    });
    xpc_connection_resume(current);
    xpc_object_t hello = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_bool(hello, "subscribe", true);
    xpc_connection_send_message(current, hello);
    xpc_release(hello);
}

void log_start_client(const char *name, log_callback handler, void *context) {
    if (!name || !*name) return;
    service_name = strdup(name);
    callback = handler;
    callback_context = context;
    client_queue = dispatch_queue_create("rs.cage.log-xpc-client", DISPATCH_QUEUE_SERIAL);
    dispatch_async(client_queue, ^{ connect_to_extension(); });
}

#endif
