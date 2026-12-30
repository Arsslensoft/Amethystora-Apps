/* The safe room's display: what plain `mutter` loads (--mutter-plugin) to lay out the one screen a room has.
 *
 * The panel is always whole and always in sight, on the left of the first screen: it holds "Close the room", and nothing can switch
 * away from the room while it is up. Every other window (Firefox and its dialogs) has the rest of the screen, maximised too. Of the
 * compositor's own shortcuts only the ones that go between windows and keyboard layouts are left.
 *
 * It draws nothing but a plain background and reads nothing: no file, no setting, no bus. */

#include <glib-object.h>
#include <meta/boxes.h>
#include <meta/compositor.h>
#include <meta/display.h>
#include <meta/keybindings.h>
#include <meta/meta-context.h>
#include <meta/meta-monitor-manager.h>
#include <meta/meta-plugin.h>
#include <meta/meta-workspace-manager.h>
#include <meta/window.h>
#include <meta/workspace.h>

#define PANEL "org.amethystora.SafeRoom"
#define PANEL_WIDTH 420

typedef struct { MetaPlugin parent; } Room;
typedef struct { MetaPluginClass parent; } RoomClass;
META_PLUGIN_DECLARE (Room, room)

static const char *const kept[] = {
  "switch-windows", "switch-windows-backward", "switch-applications", "switch-applications-backward",
  "cycle-windows", "cycle-windows-backward", "switch-input-source", "switch-input-source-backward", NULL
};

/* Logical pixels are physical ones under fractional scaling, so the panel's width follows the first screen's scale */
static int
panel_width (MetaDisplay *display, MtkRectangle *screen)
{
  int primary = meta_display_get_primary_monitor (display);

  meta_display_get_monitor_geometry (display, primary, screen);
  return MIN ((int) (PANEL_WIDTH * meta_display_get_monitor_scale (display, primary)), screen->width / 2);
}

static gboolean
is_panel (MetaWindow *window)
{
  return g_strcmp0 (meta_window_get_wm_class (window), PANEL) == 0 && meta_window_get_window_type (window) == META_WINDOW_NORMAL;
}

/* Puts a window where it belongs, and does nothing for one that is there already, so that its own signals end */
static void
place (MetaWindow *window)
{
  MetaDisplay *display = meta_window_get_display (window);
  MtkRectangle screen, now, want;
  int width;

  if (meta_window_get_window_type (window) != META_WINDOW_NORMAL || meta_display_get_primary_monitor (display) < 0)
    return;
  width = panel_width (display, &screen);
  want = is_panel (window) ? MTK_RECTANGLE_INIT (screen.x, screen.y, width, screen.height)
                           : MTK_RECTANGLE_INIT (screen.x + width, screen.y, screen.width - width, screen.height);
  if (meta_window_is_fullscreen (window))
    meta_window_unmake_fullscreen (window);
  if (meta_window_is_maximized (window))
    meta_window_unmaximize (window);
  if (is_panel (window))
    meta_window_make_above (window);
  meta_window_get_frame_rect (window, &now);
  if (!mtk_rectangle_equal (&now, &want))
    meta_window_move_resize_frame (window, TRUE, want.x, want.y, want.width, want.height);
}

static gboolean
place_later (gpointer window)
{
  g_object_set_data (window, "room-placing", NULL);
  if (meta_window_get_workspace (window))
    place (window);
  return G_SOURCE_REMOVE;
}

/* Not inside the change itself; once, however many come; and a client that refuses its size is asked at most ten times a second */
static void
changed (MetaWindow *window)
{
  if (g_object_get_data (G_OBJECT (window), "room-placing"))
    return;
  g_object_set_data (G_OBJECT (window), "room-placing", GINT_TO_POINTER (1));
  g_timeout_add_full (G_PRIORITY_DEFAULT, 100, place_later, g_object_ref (window), g_object_unref);
}

static void
all_changed (MetaDisplay *display)
{
  g_autoptr (GList) windows = meta_display_list_all_windows (display);

  for (GList *at = windows; at; at = at->next)
    changed (at->data);
}

/* A new window has the keyboard, once: nobody else gives it, and the panel is the first */
static void
shown (MetaWindow *window)
{
  if (g_object_get_data (G_OBJECT (window), "room-shown") || meta_window_get_window_type (window) != META_WINDOW_NORMAL)
    return;
  g_object_set_data (G_OBJECT (window), "room-shown", GINT_TO_POINTER (1));
  meta_window_activate (window, meta_display_get_current_time_roundtrip (meta_window_get_display (window)));
}

static void
created (MetaDisplay *display, MetaWindow *window)
{
  g_signal_connect (window, "shown", G_CALLBACK (shown), NULL);
  g_signal_connect (window, "shown", G_CALLBACK (changed), NULL);
  g_signal_connect (window, "size-changed", G_CALLBACK (changed), NULL);
  g_signal_connect (window, "position-changed", G_CALLBACK (changed), NULL);
  g_signal_connect (window, "notify::wm-class", G_CALLBACK (changed), NULL);
  g_signal_connect (window, "notify::fullscreen", G_CALLBACK (changed), NULL);
  changed (window);
}

static void
start (MetaPlugin *plugin)
{
  MetaDisplay *display = meta_plugin_get_display (plugin);
  ClutterActor *stage = CLUTTER_ACTOR (meta_compositor_get_stage (meta_display_get_compositor (display)));
  CoglColor colour;

  cogl_color_init_from_4f (&colour, 0.10f, 0.05f, 0.17f, 1.0f);
  /* An actor of its own: the stage does not paint its own colour, and what a window left behind would stay in sight */
  ClutterActor *behind = clutter_actor_new ();
  clutter_actor_set_background_color (behind, &colour);
  clutter_actor_add_constraint (behind, clutter_bind_constraint_new (stage, CLUTTER_BIND_SIZE, 0));
  clutter_actor_insert_child_below (stage, behind, NULL);
  g_signal_connect (display, "window-created", G_CALLBACK (created), NULL);
  g_signal_connect (display, "workareas-changed", G_CALLBACK (all_changed), NULL);
  clutter_actor_show (stage);
}

/* TRUE: handled here, which for every shortcut but the kept ones means that nothing happens */
static gboolean
filter (MetaPlugin *plugin, MetaKeyBinding *binding)
{
  return !g_strv_contains (kept, meta_key_binding_get_name (binding));
}

static void
room_class_init (RoomClass *klass)
{
  MetaPluginClass *plugin = META_PLUGIN_CLASS (klass);

  plugin->start = start;
  plugin->keybinding_filter = filter;
}

static void
room_init (Room *self)
{
}
