/* Oturum önbelleği */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef struct session {
    int id;
    char user[32];
    struct session *next;
} session_t;

static session_t *cache_head = NULL;

session_t *session_create(int id, const char *user) {
    session_t *s = calloc(1, sizeof(session_t));
    if (!s) return NULL;
    s->id = id;
    snprintf(s->user, sizeof(s->user), "%s", user);
    s->next = cache_head;
    cache_head = s;
    return s;
}

session_t *session_find(int id) {
    for (session_t *s = cache_head; s; s = s->next)
        if (s->id == id)
            return s;
    return NULL;
}

void session_logout(int id) {
    session_t *s = session_find(id);
    if (s) {
        printf("logout: %s\n", s->user);
        free(s);
    }
}

void audit_session(int id) {
    session_t *s = session_find(id);
    if (s)
        printf("audit: session %d belongs to %s\n", s->id, s->user);
}
