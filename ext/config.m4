PHP_ARG_ENABLE([ember],
  [whether to enable the Ember sensor],
  [AS_HELP_STRING([--enable-ember], [Enable the Ember sensor (docs/contract.md, "Sensors")])],
  [yes])

if test "$PHP_EMBER" != "no"; then
  PHP_ADD_LIBRARY(dl, 1, EMBER_SHARED_LIBADD)
  PHP_SUBST(EMBER_SHARED_LIBADD)
  PHP_NEW_EXTENSION(ember, ember.c, $ext_shared,, -DZEND_ENABLE_STATIC_TSRMLS_CACHE=1)
fi
