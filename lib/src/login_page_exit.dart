import 'package:flutter/material.dart';

/// The way back out of a [LoginPage] that was opened over another page.
///
/// Whoever opens the page says which kind it is; the page never guesses.
/// [LoginPageExit.back] is for a page one step below a named page: the
/// control reads as "back to there". [LoginPageExit.cancel] is for a page
/// opened on top of whatever the person was doing: the control reads as
/// "give this up".
@immutable
class LoginPageExit {
  /// A step back to the page named [previousPageTitle].
  const LoginPageExit.back({
    required this.onPressed,
    required String this.previousPageTitle,
    this.pageTitle,
  });

  /// Giving up on signing in and returning to what was underneath.
  const LoginPageExit.cancel({required this.onPressed, this.pageTitle})
    : previousPageTitle = null;

  /// Called when the control is pressed. It should close the page and
  /// nothing more.
  final VoidCallback onPressed;

  /// The page a [LoginPageExit.back] returns to. Apple platforms show it
  /// beside the chevron. Null for [LoginPageExit.cancel].
  final String? previousPageTitle;

  /// This page's own title, shown in the bar. Null leaves the bar untitled.
  final String? pageTitle;

  /// Whether this is a step back, as opposed to a cancel.
  bool get isBack => previousPageTitle != null;
}

/// The one top bar that draws a [LoginPageExit], in the platform's own form.
///
/// iPhone, iPad and Mac: a chevron with the previous page's name, or the word
/// Cancel, at the top left, and the title centred. Everywhere else: a back
/// arrow or a close X at the left with the title beside it.
///
/// It has no background and takes its colour from the surrounding
/// [IconTheme], which the page sets to whatever reads on the page colour.
class LoginPageExitBar extends StatelessWidget implements PreferredSizeWidget {
  const LoginPageExitBar({
    required this.exit,
    required this.platform,
    super.key,
  });

  final LoginPageExit exit;
  final TargetPlatform platform;

  /// The label of the cancel control on Apple platforms.
  static const String cancelLabel = 'Cancel';

  bool get _apple =>
      platform == TargetPlatform.iOS || platform == TargetPlatform.macOS;

  @override
  Size get preferredSize => Size.fromHeight(_apple ? 44 : kToolbarHeight);

  @override
  Widget build(BuildContext context) {
    final color = IconTheme.of(context).color;
    final title = exit.pageTitle;
    final bar = _apple
        ? _appleBar(context, color, title)
        : _materialBar(context, color, title);
    // The bar is a fixed height, so its words cannot grow without limit.
    return MediaQuery.withClampedTextScaling(maxScaleFactor: 1.3, child: bar);
  }

  Widget _appleBar(BuildContext context, Color? color, String? title) {
    final previous = exit.previousPageTitle;
    final label = Text(
      previous ?? cancelLabel,
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w400),
    );
    final control = TextButton(
      onPressed: exit.onPressed,
      style: TextButton.styleFrom(
        foregroundColor: color,
        minimumSize: const Size(44, 44),
        padding: EdgeInsets.only(left: previous == null ? 16 : 4, right: 12),
        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (previous != null) const Icon(Icons.arrow_back_ios_new, size: 20),
          if (previous != null) const SizedBox(width: 4),
          Flexible(child: label),
        ],
      ),
    );
    return LayoutBuilder(
      builder: (context, constraints) => NavigationToolbar(
        leading: ConstrainedBox(
          constraints: BoxConstraints(maxWidth: constraints.maxWidth * 0.4),
          child: control,
        ),
        middle: title == null
            ? null
            : Semantics(
                header: true,
                child: Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: color,
                    fontSize: 17,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
        middleSpacing: 8,
      ),
    );
  }

  Widget _materialBar(BuildContext context, Color? color, String? title) {
    final l10n = MaterialLocalizations.of(context);
    return Row(
      children: [
        const SizedBox(width: 4),
        IconButton(
          onPressed: exit.onPressed,
          color: color,
          tooltip: exit.isBack
              ? l10n.backButtonTooltip
              : l10n.closeButtonTooltip,
          icon: Icon(exit.isBack ? Icons.arrow_back : Icons.close),
        ),
        const SizedBox(width: 8),
        if (title != null)
          Expanded(
            child: Semantics(
              header: true,
              child: Text(
                title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(
                  context,
                ).textTheme.titleLarge?.copyWith(color: color),
              ),
            ),
          ),
      ],
    );
  }
}
