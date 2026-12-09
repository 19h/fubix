const extension = globalThis.browser ?? chrome;
extension.action.onClicked.addListener(() => {
  extension.tabs.create({url: extension.runtime.getURL("connect.html")});
});
